// SPDX-License-Identifier: GPL-2.0-only
//! Live station-wide association, replay and BA ownership.
//!
//! The platform serializes this owner with firmware station operations.
//! The caller supplies storage so neither the key inventory nor reorder
//! windows need to be constructed on a kernel stack.

use super::{Error as DispatchError, Mpdu, Rejected, Software};
use crate::{
    key::Admission,
    rx_admission::{Binding, DataPolicy, Error as AdmissionError, Link, Policy},
    session::Epoch,
    status::Station,
};
use core::{num::NonZeroU64, ops::DerefMut};
use wireless_ieee80211::{block_ack::TidRequest, qos::Tid};
use wireless_mac80211::{
    reorder::{Discard, Event, Slot},
    rx_ba::Agreement,
    rx_security::{KeyTables, Keys, Scope},
};

/// Maximum negotiated IEEE link ID inventory.
pub const LINKS: usize = 16;
/// Receive BA traffic lanes.
pub const LANES: usize = 8;

/// Association topology or operation-state error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Incorrect storage extent or occupied initial storage.
    Storage,
    /// Wrong peer, link, key scope, or firmware station identity.
    Identity,
    /// Duplicate link or already-owned slot.
    Occupied,
    /// Absent or stale link/traffic lane.
    Missing,
    /// Operation requires a closed owner or a returned key lease.
    State,
    /// Association admission revision exhausted.
    Exhausted,
}

/// Original link and group replay table. Fields are private so topology,
/// keys and capture revisions cannot be replaced independently.
#[derive(Debug)]
pub struct LinkState<K> {
    link: Link,
    policy: DataPolicy,
    group: Option<K>,
    open: bool,
}

/// A traffic lane is blocked while BA configuration is changing. It
/// must not silently bypass reorder after an uncertain firmware result.
#[derive(Debug)]
pub enum Lane<P, S> {
    /// No receive agreement is installed.
    Vacant,
    /// Admission stopped for setup/teardown; firmware result is pending.
    Closed(LaneTicket),
    /// Firmware removal acknowledged; direct RX is open and the last
    /// teardown identity can qualify its original DELBA transmission.
    Retired(LaneTicket),
    /// Serial exhaustion: only retirement of this association can clear it.
    Faulted,
    /// Acknowledged negotiated software reorder session.
    Active(LaneTicket, Software<P, S>),
}

/// Exact closed BA transaction, including the peer and device epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LaneTicket {
    epoch: Epoch,
    peer: NonZeroU64,
    tid: Tid,
    serial: NonZeroU64,
}

impl LaneTicket {
    /// Original station-wide peer.
    #[must_use = "route BA completion to the original peer"]
    pub const fn peer(self) -> NonZeroU64 {
        self.peer
    }
    /// Exact traffic lane.
    #[must_use = "complete only the original lane"]
    pub const fn tid(self) -> Tid {
        self.tid
    }
}

/// Exclusive original key table while a sleepable firmware operation
/// runs without an association lock. Restore it rather than rebuilding
/// replay state or accepting a new programming epoch accidentally.
#[must_use = "return the original key lease to its association"]
#[derive(Debug)]
pub struct KeyLease<K> {
    epoch: Epoch,
    scope: Scope,
    table: K,
    admission: Admission,
}

impl<K> KeyLease<K> {
    /// Original device epoch.
    #[must_use = "validate the lease against its original device generation"]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Original security scope.
    #[must_use = "program only the original key scope"]
    pub const fn scope(&self) -> Scope {
        self.scope
    }

    /// Whether this is a first-ever installation on active WCIDs.
    #[must_use = "do not reprogram an existing key as an initial install"]
    pub const fn initial(&self) -> bool {
        matches!(self.admission, Admission::Initial)
    }

    /// Original admission state, including the predecessor for a rotation.
    #[must_use = "select the key batch from the original lease"]
    pub const fn admission(&self) -> Admission {
        self.admission
    }

    /// Borrow the exclusive original table for key programming.
    pub fn keys<M>(&mut self) -> &mut Keys<M>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        &mut self.table
    }
}

/// One peer across all physical links and hardware receive streams.
/// `K` is an owned dereferenceable key table (e.g. a heap allocation).
/// Link and BA storage remain owned by the platform and travel with it.
#[derive(Debug)]
pub struct Peer<K, L, B> {
    epoch: Epoch,
    identity: NonZeroU64,
    revision: u64,
    pairwise: Option<K>,
    links: L,
    lanes: B,
}

fn next_revision(serial: &mut u64) -> Result<NonZeroU64, Error> {
    let next = serial
        .checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(Error::Exhausted)?;
    *serial = next.get();
    Ok(next)
}

impl<K, L, B> Peer<K, L, B> {
    /// The original device epoch.
    #[must_use = "reject old device generations"]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Station-wide incarnation shared by all its link WCIDs.
    #[must_use = "route packets to their original association"]
    pub const fn identity(&self) -> NonZeroU64 {
        self.identity
    }
}

impl<K, L, B> Peer<K, L, B>
where
    L: AsMut<[Option<LinkState<K>>]> + AsRef<[Option<LinkState<K>>]>,
{
    /// Construct a private association with one original pairwise table.
    /// # Errors
    /// Invalid storage, or a key table belonging to another peer.
    pub fn new<M, P, S>(
        epoch: Epoch,
        peer: NonZeroU64,
        pairwise: K,
        links: L,
        lanes: B,
    ) -> Result<Self, Error>
    where
        K: DerefMut<Target = Keys<M>>,
        B: AsRef<[Lane<P, S>]>,
    {
        if links.as_ref().len() != LINKS
            || links.as_ref().iter().any(Option::is_some)
            || lanes.as_ref().len() != LANES
            || lanes
                .as_ref()
                .iter()
                .any(|lane| !matches!(lane, Lane::Vacant))
        {
            return Err(Error::Storage);
        }
        if pairwise.scope() != (Scope::Pairwise { peer }) || pairwise.receive_only() {
            return Err(Error::Identity);
        }
        Ok(Self {
            epoch,
            identity: peer,
            revision: 0,
            pairwise: Some(pairwise),
            links,
            lanes,
        })
    }

    /// Attach a private, initially closed link with its own group table.
    /// The owner, not the caller, assigns the admission revision.
    /// # Errors
    /// Invalid topology, duplicate ID/WCID or wrong group-key scope.
    pub fn attach<M>(&mut self, mut link: Link, policy: Policy, group: K) -> Result<(), Error>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        if self.pairwise.is_none() {
            return Err(Error::State);
        }
        if link.station.epoch != self.epoch
            || link.peer != self.identity
            || usize::from(link.id) >= LINKS
            || group.scope()
                != (Scope::Group {
                    peer: self.identity,
                    link: link.lifetime,
                })
            || !group.receive_only()
        {
            return Err(Error::Identity);
        }
        if self.links.as_ref().iter().flatten().any(|slot| {
            slot.link.id == link.id
                || slot.link.station.wlan == link.station.wlan
                || slot.link.station.incarnation == link.station.incarnation
                || slot.link.lifetime == link.lifetime
        }) {
            return Err(Error::Occupied);
        }
        link.revision = next_revision(&mut self.revision)?;
        self.links.as_mut()[usize::from(link.id)] = Some(LinkState {
            link,
            policy: DataPolicy::new(policy, link.revision),
            group: Some(group),
            open: false,
        });
        Ok(())
    }

    fn exact(&mut self, station: Station) -> Result<&mut LinkState<K>, Error> {
        self.links
            .as_mut()
            .iter_mut()
            .flatten()
            .find(|slot| slot.link.station == station)
            .ok_or(Error::Missing)
    }

    /// All original firmware link identities, including closed ones.
    pub fn stations(&self) -> impl Iterator<Item = Station> + '_ {
        self.links
            .as_ref()
            .iter()
            .flatten()
            .map(|slot| slot.link.station)
    }

    /// Original physical link inventory, including closed links. Used
    /// only for ownership retirement, never as receive admission.
    pub fn retained_links(&self) -> impl Iterator<Item = Link> + '_ {
        self.links.as_ref().iter().flatten().map(|slot| slot.link)
    }

    /// Borrow the original pairwise table without transferring ownership.
    /// The caller serializes this observation with lease checkout and
    /// restoration. No replay floor or key material is duplicated.
    #[must_use = "observe the actual native pairwise authority"]
    pub fn pairwise<M>(&self) -> Option<&Keys<M>>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        self.pairwise.as_deref()
    }

    /// All original key leases have returned.
    #[must_use = "do not destroy an association with outstanding key leases"]
    pub fn keys_returned(&self) -> bool {
        self.pairwise.is_some()
            && self
                .links
                .as_ref()
                .iter()
                .flatten()
                .all(|slot| slot.group.is_some())
    }

    /// Close packet admission before changing policy or keys. Old captures
    /// cannot re-enter once reopened, even if the WCID has not changed.
    /// # Errors
    /// Station is not owned by this association.
    pub fn close(&mut self, station: Station) -> Result<(), Error> {
        self.exact(station)?.open = false;
        Ok(())
    }

    /// Change physical receive framing only on a closed link.
    /// # Errors
    /// Missing station or still-open admission.
    pub fn policy(&mut self, station: Station, policy: Policy) -> Result<(), Error> {
        let slot = self.exact(station)?;
        if slot.open {
            return Err(Error::State);
        }
        // Opening renews both the physical link and data revisions.
        slot.policy = DataPolicy::new(policy, slot.link.revision);
        Ok(())
    }

    /// Atomically change host-only data policies on original active links.
    ///
    /// Management RX, key ownership and replay floors are unchanged.
    /// Every changed data revision excludes all earlier captures. Links
    /// with identical policy retain their original admission revision.
    /// # Errors
    /// Empty, duplicate or stale links, changed physical RX configuration,
    /// unavailable keys, or revision exhaustion. No partial change.
    pub fn data_policy<M>(&mut self, updates: &[(Link, Policy)]) -> Result<bool, Error>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        if updates.is_empty() || self.pairwise.is_none() {
            return Err(Error::State);
        }
        let slots = self.links.as_ref();
        let mut changed = false;
        for (index, (link, policy)) in updates.iter().enumerate() {
            let slot = slots
                .get(usize::from(link.id))
                .and_then(Option::as_ref)
                .filter(|slot| slot.open && slot.link == *link && slot.group.is_some())
                .ok_or(Error::Identity)?;
            let previous = slot.policy.configuration();
            if policy.protocol < 1536
                || updates[..index].iter().any(|(old, _)| old.id == link.id)
                || previous.role != policy.role
                || previous.four_address != policy.four_address
                || previous.direct_link_peer != policy.direct_link_peer
                || previous.offload != policy.offload
                || previous.protocol != policy.protocol
            {
                return Err(Error::Identity);
            }
            changed |= previous != *policy;
        }
        if !changed {
            return Ok(false);
        }
        let revision = next_revision(&mut self.revision)?;
        for (link, policy) in updates {
            // The checked exclusive slots cannot change here.
            if let Some(slot) = self.links.as_mut()[usize::from(link.id)].as_mut()
                && slot.policy.configuration() != *policy
            {
                slot.policy = DataPolicy::new(*policy, revision);
            }
        }
        Ok(true)
    }

    /// Open an original link after acknowledged firmware programming and
    /// the platform's old RX/event fence. This cannot prove that fence.
    /// # Errors
    /// Missing link, outstanding key lease, or exhausted revision.
    pub fn open(&mut self, station: Station) -> Result<Link, Error> {
        if self.pairwise.is_none() {
            return Err(Error::State);
        }
        let slot = self
            .links
            .as_mut()
            .iter_mut()
            .flatten()
            .find(|slot| slot.link.station == station)
            .ok_or(Error::Missing)?;
        if slot.open || slot.group.is_none() {
            return Err(Error::State);
        }
        slot.link.revision = next_revision(&mut self.revision)?;
        slot.policy = DataPolicy::new(slot.policy.configuration(), slot.link.revision);
        slot.open = true;
        Ok(slot.link)
    }

    /// Detach the original closed link after platform station retirement.
    /// # Errors
    /// Missing link, open admission or outstanding key lease.
    pub fn detach(&mut self, station: Station) -> Result<K, Error> {
        if self.pairwise.is_none() {
            return Err(Error::State);
        }
        let slot = self
            .links
            .as_mut()
            .iter_mut()
            .find(|slot| {
                slot.as_ref()
                    .is_some_and(|link| link.link.station == station)
            })
            .ok_or(Error::Missing)?;
        if slot
            .as_ref()
            .is_some_and(|link| link.open || link.group.is_none())
        {
            return Err(Error::State);
        }
        slot.take()
            .and_then(|link| link.group)
            .ok_or(Error::Missing)
    }

    /// Resolve a live WCID using the caller's current station-registry
    /// identity, not merely a link ID or reusable wire WCID.
    pub fn with_link<M, R>(
        &mut self,
        station: Station,
        visit: impl FnOnce(Link, DataPolicy, &mut KeyTables<'_, M>) -> R,
    ) -> Option<R>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        let (link, policy, mut tables) = resolve(&mut self.pairwise, self.links.as_mut(), station)?;
        Some(visit(link, policy, &mut tables))
    }

    /// Take the original key owner while all affected link admissions
    /// are closed. No link may reopen until the table returns.
    /// # Errors
    /// Wrong scope, open affected links, or an outstanding lease.
    pub fn take_key<M>(&mut self, scope: Scope) -> Result<KeyLease<K>, Error>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        self.take_key_with_mode(scope, Admission::Closed)
    }

    /// Take a virgin association key table without retiring its WCIDs.
    /// All affected links must be open. Removing the table blocks
    /// native admission until the exclusive original owner returns.
    ///
    /// # Errors
    /// An earlier key was programmed, the scope is busy or a link is closed.
    pub fn take_initial_key<M>(&mut self, scope: Scope) -> Result<KeyLease<K>, Error>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        self.take_key_with_mode(scope, Admission::Initial)
    }

    /// Take the original receive-only table during GTK rotation. Taking
    /// this table excludes data admission on its link until restoration.
    ///
    /// # Errors
    /// The original GTK is stale, its owner is closed, or a lease is out.
    pub fn take_group_rotation<M>(
        &mut self,
        previous: wireless_mac80211::rx_security::Identity,
    ) -> Result<KeyLease<K>, Error>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        self.take_key_with_mode(previous.scope, Admission::Rotate(previous))
    }

    fn take_key_with_mode<M>(
        &mut self,
        scope: Scope,
        admission: Admission,
    ) -> Result<KeyLease<K>, Error>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        let eligible = |table: &K| match admission {
            Admission::Closed => true,
            Admission::Initial => table.stable() && !table.has_programmed(),
            Admission::Rotate(previous) => table.current_receive_group() == Some(previous),
        };
        let table = match scope {
            Scope::Pairwise { peer } if peer == self.identity => {
                if self
                    .links
                    .as_ref()
                    .iter()
                    .flatten()
                    .any(|slot| slot.open != admission.active() || slot.group.is_none())
                {
                    return Err(Error::State);
                }
                if !self.pairwise.as_ref().is_some_and(eligible) {
                    return Err(Error::State);
                }
                self.pairwise.take().ok_or(Error::State)?
            }
            Scope::Group { peer, link } if peer == self.identity => {
                if self.pairwise.is_none() {
                    return Err(Error::State);
                }
                let slot = self
                    .links
                    .as_mut()
                    .iter_mut()
                    .flatten()
                    .find(|slot| slot.link.lifetime == link)
                    .ok_or(Error::Missing)?;
                if slot.open != admission.active() || !slot.group.as_ref().is_some_and(eligible) {
                    return Err(Error::State);
                }
                slot.group.take().ok_or(Error::State)?
            }
            _ => return Err(Error::Identity),
        };
        Ok(KeyLease {
            epoch: self.epoch,
            scope,
            table,
            admission,
        })
    }

    /// Restore the same exclusive key lease, preserving replay counters
    /// and programming results. On mismatch return the lease unchanged.
    /// # Errors
    /// The lease belongs to a different association, epoch or occupied slot.
    pub fn restore_key<M>(&mut self, lease: KeyLease<K>) -> Result<(), KeyLease<K>>
    where
        K: DerefMut<Target = Keys<M>>,
    {
        if lease.epoch != self.epoch || lease.table.scope() != lease.scope {
            return Err(lease);
        }
        let target = match lease.scope {
            Scope::Pairwise { peer } if peer == self.identity => &mut self.pairwise,
            Scope::Group { peer, link } if peer == self.identity => {
                let Some(slot) = self.links.as_mut().iter_mut().flatten().find(|slot| {
                    slot.link.lifetime == link && (lease.admission.active() || !slot.open)
                }) else {
                    return Err(lease);
                };
                &mut slot.group
            }
            _ => return Err(lease),
        };
        if target.is_some() {
            return Err(lease);
        }
        *target = Some(lease.table);
        Ok(())
    }
}

fn resolve<'a, K, M>(
    pairwise: &'a mut Option<K>,
    links: &'a mut [Option<LinkState<K>>],
    station: Station,
) -> Option<(Link, DataPolicy, KeyTables<'a, M>)>
where
    K: DerefMut<Target = Keys<M>>,
{
    let slot = links
        .iter_mut()
        .flatten()
        .find(|slot| slot.open && slot.link.station == station)?;
    let tables = KeyTables {
        pairwise: Some(pairwise.as_deref_mut()?),
        group: Some(slot.group.as_deref_mut()?),
    };
    Some((slot.link, slot.policy, tables))
}

/// Ordered receive release. Current policy and original key tables are
/// supplied only after revalidating the captured link and key incarnation.
#[derive(Debug)]
pub enum Released<'a, M, P> {
    /// An owner may enter final ordered replay and delivery admission.
    Ready {
        /// Original complete MPDU.
        packet: P,
        /// Current link including its admission revision.
        link: Link,
        /// Current association policy.
        policy: DataPolicy,
        /// Exact live pairwise and group tables.
        tables: KeyTables<'a, M>,
    },
    /// Rejected before final replay admission.
    Rejected(Rejected<P>),
    /// Reorder engine discarded this original owner.
    Discarded {
        /// Original owner retired without replay admission.
        packet: P,
        /// Exact reorder retirement reason.
        reason: Discard,
    },
    /// The original receive agreement reached its inactivity deadline.
    Inactive {
        /// Station-wide peer identity.
        peer: NonZeroU64,
        /// The agreement requiring firmware teardown.
        agreement: Agreement,
        /// Exact closed lane; serial exhaustion requires recovery.
        ticket: Result<LaneTicket, Error>,
    },
}

fn validate<K, M>(
    pairwise: &mut Option<K>,
    links: &mut [Option<LinkState<K>>],
    binding: Binding,
    current: &mut impl FnMut(Link) -> bool,
) -> Result<(), DispatchError>
where
    K: DerefMut<Target = Keys<M>>,
{
    let (link, policy, tables) =
        resolve(pairwise, links, binding.link().station).ok_or(DispatchError::Closed)?;
    if !current(link) {
        return Err(DispatchError::Admission(AdmissionError::Link));
    }
    binding
        .check_current(link, policy, &tables)
        .map_err(DispatchError::Admission)
}

fn deliver<K, M, P: Mpdu>(
    pairwise: &mut Option<K>,
    links: &mut [Option<LinkState<K>>],
    packet: P,
    current: &mut impl FnMut(Link) -> bool,
    emit: &mut impl FnMut(Released<'_, M, P>),
) where
    K: DerefMut<Target = Keys<M>>,
{
    let binding = packet.binding();
    let result = resolve(pairwise, links, binding.link().station)
        .ok_or(DispatchError::Closed)
        .and_then(|(link, policy, tables)| {
            if !current(link) {
                return Err(DispatchError::Admission(AdmissionError::Link));
            }
            binding
                .check_current(link, policy, &tables)
                .map_err(DispatchError::Admission)?;
            Ok((link, policy, tables))
        });
    match result {
        Ok((link, policy, tables)) => emit(Released::Ready {
            packet,
            link,
            policy,
            tables,
        }),
        Err(reason) => emit(Released::Rejected(Rejected {
            owner: packet,
            reason,
        })),
    }
}

fn release_event<K, M, P: Mpdu>(
    pairwise: &mut Option<K>,
    links: &mut [Option<LinkState<K>>],
    event: Event<P>,
    current: &mut impl FnMut(Link) -> bool,
    emit: &mut impl FnMut(Released<'_, M, P>),
) where
    K: DerefMut<Target = Keys<M>>,
{
    match event {
        Event::Deliver { packet, .. } => deliver(pairwise, links, packet, current, emit),
        Event::Discard { packet, reason, .. } => emit(Released::Discarded { packet, reason }),
    }
}

impl<K, L, B> Peer<K, L, B>
where
    L: AsMut<[Option<LinkState<K>>]> + AsRef<[Option<LinkState<K>>]>,
{
    /// Installed BA agreement, not a pending negotiation.
    pub fn agreement<P, S>(&self, tid: Tid) -> Option<Agreement>
    where
        P: Mpdu,
        S: DerefMut<Target = [Slot<P>]>,
        B: AsRef<[Lane<P, S>]>,
    {
        self.active_agreement(tid).map(|(_, agreement)| agreement)
    }

    /// Identity of the acknowledged installed window. Identical protocol
    /// parameters do not identify a replacement agreement.
    pub fn active_agreement<P, S>(&self, tid: Tid) -> Option<(LaneTicket, Agreement)>
    where
        P: Mpdu,
        S: DerefMut<Target = [Slot<P>]>,
        B: AsRef<[Lane<P, S>]>,
    {
        match self.lanes.as_ref().get(usize::from(tid.get()))? {
            Lane::Active(ticket, lane) => Some((*ticket, lane.agreement())),
            _ => None,
        }
    }

    /// Block a BA lane and reclaim its original queued owners.
    /// Replacing a pending transaction requires fencing its old firmware
    /// operation first; stale host completions cannot reopen a newer lane. The caller
    /// subsequently completes firmware setup or removal; closed lanes
    /// reject traffic instead of bypassing reorder.
    /// # Errors
    /// Unsupported TID.
    pub fn close_lane<P, S>(
        &mut self,
        tid: Tid,
        emit: impl FnMut(Event<P>),
    ) -> Result<LaneTicket, Error>
    where
        P: Mpdu,
        S: DerefMut<Target = [Slot<P>]>,
        B: AsMut<[Lane<P, S>]>,
    {
        let slot = self
            .lanes
            .as_mut()
            .get_mut(usize::from(tid.get()))
            .ok_or(Error::Missing)?;
        let serial = next_revision(&mut self.revision);
        let replacement = serial.map_or(Lane::Faulted, |serial| {
            Lane::Closed(LaneTicket {
                epoch: self.epoch,
                peer: self.identity,
                tid,
                serial,
            })
        });
        if let Lane::Active(_, lane) = core::mem::replace(slot, replacement) {
            drop(lane.teardown(emit));
        }
        match slot {
            Lane::Closed(ticket) => Ok(*ticket),
            _ => Err(Error::Exhausted),
        }
    }

    /// Publish the original prepared session after acknowledged firmware
    /// BA setup. A closed or uncertain lane must never bypass reorder.
    /// # Errors
    /// Wrong peer/TID, stale transaction, or a lane not closed for setup.
    pub fn install_lane<P, S>(
        &mut self,
        ticket: LaneTicket,
        mut lane: Software<P, S>,
        now: u64,
    ) -> Result<(), Software<P, S>>
    where
        P: Mpdu,
        S: DerefMut<Target = [Slot<P>]>,
        B: AsMut<[Lane<P, S>]>,
    {
        let domain = lane.domain();
        if domain.peer != self.identity {
            return Err(lane);
        }
        if domain.tid != ticket.tid {
            return Err(lane);
        }
        let Some(slot) = self.lanes.as_mut().get_mut(usize::from(domain.tid.get())) else {
            return Err(lane);
        };
        if !matches!(slot, Lane::Closed(current) if *current == ticket) {
            return Err(lane);
        }
        lane.session.restart_inactivity(now);
        *slot = Lane::Active(ticket, lane);
        Ok(())
    }

    /// Allow direct delivery only after confirmed firmware BA removal.
    /// # Errors
    /// Wrong TID or stale closed-lane transaction.
    pub fn disable_lane<P, S>(&mut self, ticket: LaneTicket) -> Result<(), Error>
    where
        B: AsMut<[Lane<P, S>]>,
    {
        let slot = self
            .lanes
            .as_mut()
            .get_mut(usize::from(ticket.tid.get()))
            .ok_or(Error::Missing)?;
        if !matches!(slot, Lane::Closed(current) if *current == ticket) {
            return Err(Error::State);
        }
        *slot = Lane::Retired(ticket);
        Ok(())
    }

    /// Last completed teardown until another transaction replaces it.
    pub fn retired_lane<P, S>(&self, tid: Tid) -> Option<LaneTicket>
    where
        B: AsRef<[Lane<P, S>]>,
    {
        match self.lanes.as_ref().get(usize::from(tid.get()))? {
            Lane::Retired(ticket) => Some(*ticket),
            _ => None,
        }
    }

    /// Current closed transaction, retained across a retryable failure.
    pub fn pending_lane<P, S>(&self, tid: Tid) -> Option<LaneTicket>
    where
        B: AsRef<[Lane<P, S>]>,
    {
        match self.lanes.as_ref().get(usize::from(tid.get()))? {
            Lane::Closed(ticket) => Some(*ticket),
            _ => None,
        }
    }

    /// Route one complete MPDU through the station-wide lane, or direct
    /// delivery when no agreement exists. Revalidate each released packet
    /// independently because it may belong to a different MLO link.
    pub fn receive<M, P, S>(
        &mut self,
        packet: P,
        now: u64,
        mut current: impl FnMut(Link) -> bool,
        mut emit: impl FnMut(Released<'_, M, P>),
    ) where
        K: DerefMut<Target = Keys<M>>,
        P: Mpdu,
        S: DerefMut<Target = [Slot<P>]>,
        B: AsMut<[Lane<P, S>]>,
    {
        let binding = packet.binding();
        let pairwise = &mut self.pairwise;
        let links = self.links.as_mut();
        if let Err(reason) = validate(pairwise, links, binding, &mut current) {
            emit(Released::Rejected(Rejected {
                owner: packet,
                reason,
            }));
            return;
        }
        if let Some(domain) = binding.block_ack_domain()
            && let Some(lane) = self.lanes.as_mut().get_mut(usize::from(domain.tid.get()))
        {
            match lane {
                Lane::Active(_, lane) => {
                    if binding.aggregate() && !lane.agreement().amsdu() {
                        emit(Released::Rejected(Rejected {
                            owner: packet,
                            reason: DispatchError::Aggregate,
                        }));
                    } else {
                        lane.session
                            .receive_complete(binding.sequence(), packet, now, |event| {
                                release_event(pairwise, links, event, &mut current, &mut emit);
                            });
                    }
                    return;
                }
                Lane::Closed(_) | Lane::Faulted => {
                    emit(Released::Rejected(Rejected {
                        owner: packet,
                        reason: DispatchError::Closed,
                    }));
                    return;
                }
                Lane::Vacant | Lane::Retired(_) => {}
            }
        }
        deliver(pairwise, links, packet, &mut current, &mut emit);
    }

    /// Earliest active reorder deadline across the station's lanes.
    pub fn reorder_deadline<P, S>(&self) -> Option<u64>
    where
        P: Mpdu,
        S: DerefMut<Target = [Slot<P>]>,
        B: AsRef<[Lane<P, S>]>,
    {
        self.lanes
            .as_ref()
            .iter()
            .filter_map(|lane| match lane {
                Lane::Active(_, lane) => lane.reorder_deadline(),
                _ => None,
            })
            .min()
    }

    /// Earliest agreement inactivity deadline, independent of reorder.
    pub fn inactivity_deadline<P, S>(&self) -> Option<u64>
    where
        P: Mpdu,
        S: DerefMut<Target = [Slot<P>]>,
        B: AsRef<[Lane<P, S>]>,
    {
        self.lanes
            .as_ref()
            .iter()
            .filter_map(|lane| match lane {
                Lane::Active(_, lane) => lane.inactivity_deadline(),
                _ => None,
            })
            .min()
    }

    /// Process gap timers and return expired agreements to the control
    /// plane. Expired lanes remain closed until firmware removal succeeds.
    pub fn expire<M, P, S>(
        &mut self,
        now: u64,
        mut current: impl FnMut(Link) -> bool,
        mut emit: impl FnMut(Released<'_, M, P>),
    ) where
        K: DerefMut<Target = Keys<M>>,
        P: Mpdu,
        S: DerefMut<Target = [Slot<P>]>,
        B: AsMut<[Lane<P, S>]>,
    {
        let pairwise = &mut self.pairwise;
        let links = self.links.as_mut();
        for slot in self.lanes.as_mut() {
            if let Lane::Active(_, lane) = slot {
                if lane.inactivity_expired(now) {
                    let agreement = lane.agreement();
                    let serial = next_revision(&mut self.revision);
                    let ticket = serial.map(|serial| LaneTicket {
                        epoch: self.epoch,
                        peer: self.identity,
                        tid: agreement.tid(),
                        serial,
                    });
                    let replacement = ticket.map_or(Lane::Faulted, Lane::Closed);
                    if let Lane::Active(_, lane) = core::mem::replace(slot, replacement) {
                        drop(lane.teardown(|event| match event {
                            Event::Discard { packet, reason, .. } => {
                                emit(Released::Discarded { packet, reason });
                            }
                            Event::Deliver { packet, .. } => emit(Released::Discarded {
                                packet,
                                reason: Discard::Teardown,
                            }),
                        }));
                        emit(Released::Inactive {
                            peer: self.identity,
                            agreement,
                            ticket,
                        });
                    }
                } else {
                    lane.release(now, |event| {
                        release_event(pairwise, links, event, &mut current, &mut emit);
                    });
                }
            }
        }
    }

    /// Apply a validated BAR from a current link to its station-wide lane.
    /// The caller validates the actual BAR transmitter/receiver.
    /// # Errors
    /// Closed/stale link, absent agreement, or wrong traffic domain.
    pub fn bar<M, P, S>(
        &mut self,
        link: Link,
        request: TidRequest,
        now: u64,
        mut current: impl FnMut(Link) -> bool,
        mut emit: impl FnMut(Released<'_, M, P>),
    ) -> Result<(), DispatchError>
    where
        K: DerefMut<Target = Keys<M>>,
        P: Mpdu,
        S: DerefMut<Target = [Slot<P>]>,
        B: AsMut<[Lane<P, S>]>,
    {
        let pairwise = &mut self.pairwise;
        let links = self.links.as_mut();
        let (live, _, _) = resolve(pairwise, links, link.station).ok_or(DispatchError::Closed)?;
        if link != live || !current(live) {
            return Err(DispatchError::Admission(AdmissionError::Link));
        }
        let Some(Lane::Active(_, lane)) =
            self.lanes.as_mut().get_mut(usize::from(request.tid.get()))
        else {
            return Err(DispatchError::Closed);
        };
        lane.bar(link, request, now, |event| {
            release_event(pairwise, links, event, &mut current, &mut emit);
        })
    }
}
