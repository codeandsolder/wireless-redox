// SPDX-License-Identifier: GPL-2.0-only
//! Original link queue receipts, with bounded registration and retirement.
//!
//! The scheduler remains the sole packet/queue owner. This index retains
//! only the exact allocated routes, so partial setup and physical drain
//! cannot lose a queue identity or confuse legacy and MLD link zero.

use core::{num::NonZeroU64, ops::DerefMut};
use wireless_ieee80211::qos::Tid;

use super::{ApSource, Error, Packet, Peer, Radio, Route, ap, key::KeyAuthority};
use crate::{
    ap::{buffer::Storage, lifecycle::ApLink},
    mlme::{RxLink, Station},
    tx_scheduler::{
        OwnerId, OwnerSlot, PacketSlot, PeerPause, PriorityInput, QosMap, QueueSlot, Traffic, Wmm,
    },
};

/// Maximum queue receipts needed for eight data and eight control classes.
pub const LINK_QUEUES: usize = 16;

/// Original per-link queue index.
#[derive(Debug)]
pub struct LinkQueues<S, L = RxLink> {
    owner: OwnerId,
    source: L,
    qos: bool,
    closed: bool,
    routes: S,
}

impl<S: DerefMut<Target = [Option<Route>]>> LinkQueues<S> {
    /// Initialize private receipt storage, before allocating scheduler queues.
    ///
    /// # Errors
    /// Foreign association, wrong link or nonempty/incorrect storage.
    pub fn new<K: KeyAuthority>(
        peer: &Peer<K>,
        station: &Station,
        link: u8,
        qos: bool,
        routes: S,
    ) -> Result<Self, Error> {
        let connection = peer.connection();
        let original = station.request(connection).ok_or(Error::Stale)?;
        let link_owner = original.target.link(link).ok_or(Error::Stale)?;
        if station.current() != Some(connection) || original.peer_lifetime != peer.lifetime() {
            return Err(Error::Stale);
        }
        Self::from_source(
            peer.owner(),
            RxLink {
                connection,
                id: link,
                lifetime: link_owner.lifetime,
            },
            qos,
            routes,
        )
    }

    fn check<K: KeyAuthority>(&self, peer: &Peer<K>) -> Result<(), Error> {
        if self.owner != peer.owner() || self.source.connection != peer.connection() {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Allocate every exact queue, preserving partial original receipts.
    ///
    /// # Errors
    /// Foreign/closed association or insufficient scheduler storage.
    pub fn populate<P, O, Q, A, K: KeyAuthority>(
        &mut self,
        radio: &mut Radio<P, O, Q, A>,
        peer: &Peer<K>,
        station: &Station,
    ) -> Result<(), Error>
    where
        O: DerefMut<Target = [OwnerSlot]>,
        Q: DerefMut<Target = [QueueSlot]>,
        A: DerefMut<Target = [PacketSlot<Packet<P>>]>,
    {
        self.check(peer)?;
        peer.check_source(station, self.source)?;
        let link = self.source.id;
        self.populate_with(|traffic| radio.add_queue(peer, station, link, traffic))
    }

    /// Drain one original software packet for disposal outside locks.
    ///
    /// # Errors
    /// Foreign peer, unclosed admission or stale queue receipt.
    pub fn drain<P, O, Q, A, K: KeyAuthority>(
        &self,
        radio: &mut Radio<P, O, Q, A>,
        peer: &Peer<K>,
    ) -> Result<Option<Packet<P>>, Error>
    where
        O: DerefMut<Target = [OwnerSlot]>,
        Q: DerefMut<Target = [QueueSlot]>,
        A: DerefMut<Target = [PacketSlot<Packet<P>>]>,
    {
        self.check(peer)?;
        self.drain_with(|queue| radio.drain(peer, queue))
    }

    /// Retire the exact closed set after physical drain.
    ///
    /// # Errors
    /// Foreign peer, open admission or outstanding queue/physical owner.
    pub fn retire<P, O, Q, A, K: KeyAuthority>(
        &mut self,
        radio: &mut Radio<P, O, Q, A>,
        peer: &Peer<K>,
    ) -> Result<(), Error>
    where
        O: DerefMut<Target = [OwnerSlot]>,
        Q: DerefMut<Target = [QueueSlot]>,
        A: DerefMut<Target = [PacketSlot<Packet<P>>]>,
    {
        self.check(peer)?;
        self.retire_with(|queue| radio.retire_queue(peer, queue))
    }
}

impl<S: DerefMut<Target = [Option<Route<L>>]>, L: Copy + Eq> LinkQueues<S, L> {
    fn from_source(owner: OwnerId, source: L, qos: bool, routes: S) -> Result<Self, Error> {
        let count = if qos { LINK_QUEUES } else { 2 };
        if routes.len() != count || routes.iter().any(Option::is_some) {
            return Err(Error::Queue(crate::tx_scheduler::Error::Invalid));
        }
        Ok(Self {
            owner,
            source,
            qos,
            closed: false,
            routes,
        })
    }

    /// Exact association and link selected at registration.
    #[must_use = "retain the original connection and link lifetime"]
    pub const fn source(&self) -> L {
        self.source
    }

    /// Original negotiated queue geometry.
    #[must_use = "do not replace live queues with incompatible `QoS` geometry"]
    pub const fn qos(&self) -> bool {
        self.qos
    }

    /// Whether all original queues exist and admission remains open.
    #[must_use = "do not admit packets into a partially registered set"]
    pub fn ready(&self) -> bool {
        !self.closed && self.routes.iter().all(Option::is_some)
    }

    fn traffic(qos: bool, slot: usize) -> Traffic {
        if qos {
            let tid = u8::try_from(slot & 7)
                .ok()
                .and_then(Tid::new)
                .unwrap_or(Tid::ZERO);
            if slot < 8 {
                Traffic::Data(tid)
            } else {
                Traffic::ControlPort(Some(tid))
            }
        } else if slot == 0 {
            Traffic::NonQos
        } else {
            Traffic::ControlPort(None)
        }
    }

    fn populate_with(
        &mut self,
        mut allocate: impl FnMut(Traffic) -> Result<Route<L>, Error>,
    ) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Admission);
        }
        for (index, slot) in self.routes.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(allocate(Self::traffic(self.qos, index))?);
            }
        }
        Ok(())
    }

    /// Resolve classification through the original queue receipts.
    ///
    /// # Errors
    /// Partial/closed registration or inconsistent receipt inventory.
    pub fn select(
        &self,
        control: bool,
        priority: PriorityInput,
        wmm: Wmm,
        map: Option<QosMap<'_>>,
    ) -> Result<Route<L>, Error> {
        if !self.ready() {
            return Err(Error::Admission);
        }
        let index = if self.qos {
            let tid = wmm.classify(priority.classify(map), true, control).tid;
            usize::from(tid.get()) + usize::from(control) * 8
        } else {
            usize::from(control)
        };
        self.routes
            .get(index)
            .copied()
            .flatten()
            .ok_or(Error::Stale)
    }

    /// One exact original route for binding the whole link to its RF owner.
    /// This does not select or reserve a packet.
    ///
    /// # Errors
    /// Partial or closed queue registration.
    pub fn binding_route(&self) -> Result<Route<L>, Error> {
        if !self.ready() {
            return Err(Error::Admission);
        }
        self.routes.first().copied().flatten().ok_or(Error::Stale)
    }

    /// Match an already selected exact queue and original link.
    #[must_use = "resolve only original live queue receipts"]
    pub fn contains(&self, route: Route<L>) -> bool {
        self.ready() && self.retains(route)
    }

    /// Identify an exact original queue even after admission closes.
    /// This does not authorize selection or submission; a private mapped
    /// packet may still need its original queue for cancellation.
    #[must_use = "retain the original route through cancellation"]
    pub fn retains(&self, route: Route<L>) -> bool {
        self.routes.contains(&Some(route))
    }

    /// Close every original queue, including partial setup.
    ///
    /// # Errors
    /// Foreign or inconsistent original queue receipt.
    pub fn close<P, O, Q, A>(&mut self, radio: &mut Radio<P, O, Q, A>) -> Result<(), Error>
    where
        O: DerefMut<Target = [OwnerSlot]>,
        Q: DerefMut<Target = [QueueSlot]>,
        A: DerefMut<Target = [PacketSlot<Packet<P>>]>,
    {
        self.closed = true;
        for route in self.routes.iter().flatten().copied() {
            radio.close_queue(route)?;
        }
        Ok(())
    }

    fn drain_with<P>(
        &self,
        drain: impl FnMut(crate::tx_scheduler::QueueId) -> Result<Option<Packet<P>>, Error>,
    ) -> Result<Option<Packet<P>>, Error> {
        if !self.closed {
            return Err(Error::Admission);
        }
        self.drain_stopped_with(drain)
    }

    fn drain_stopped_with<P>(
        &self,
        mut drain: impl FnMut(crate::tx_scheduler::QueueId) -> Result<Option<Packet<P>>, Error>,
    ) -> Result<Option<Packet<P>>, Error> {
        for route in self.routes.iter().flatten() {
            if let Some(packet) = drain(route.queue())? {
                return Ok(Some(packet));
            }
        }
        Ok(None)
    }

    fn retire_with(
        &mut self,
        mut retire: impl FnMut(crate::tx_scheduler::QueueId) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if !self.closed {
            return Err(Error::Admission);
        }
        let mut failure = None;
        for slot in self.routes.iter_mut() {
            if let Some(route) = *slot {
                match retire(route.queue()) {
                    Ok(()) => *slot = None,
                    Err(error) => failure = Some(error),
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

impl<S: DerefMut<Target = [Option<Route<ApSource>>]>> LinkQueues<S, ApSource> {
    /// Initialize private AP receipts against the original association.
    ///
    /// # Errors
    /// Stale association/link or incorrect receipt storage.
    pub fn new_ap<C, T, K: KeyAuthority>(
        link: &ap::Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        qos: bool,
        routes: S,
    ) -> Result<Self, Error> {
        Self::from_source(link.peer.owner(), link.source()?, qos, routes)
    }

    fn check_ap<K: KeyAuthority>(&self, peer: &ap::Peer<K>) -> Result<(), Error> {
        if self.owner != peer.owner() || self.source.association != peer.association() {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Populate exact AP queue receipts, preserving partial setup on failure.
    ///
    /// # Errors
    /// Foreign/closed association or insufficient scheduler storage.
    pub fn populate_ap<P, O, Q, A, C, T, K: KeyAuthority>(
        &mut self,
        radio: &mut Radio<P, O, Q, A>,
        link: &ap::Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
    ) -> Result<(), Error>
    where
        O: DerefMut<Target = [OwnerSlot]>,
        Q: DerefMut<Target = [QueueSlot]>,
        A: DerefMut<Target = [PacketSlot<Packet<P>>]>,
    {
        self.check_ap(link.peer)?;
        if self.source != link.source()? {
            return Err(Error::Stale);
        }
        self.populate_with(|traffic| radio.add_ap_queue(link, traffic))
    }

    /// Drain one original AP software packet after closing admission.
    ///
    /// # Errors
    /// Foreign peer, unclosed admission or stale queue receipt.
    pub fn drain_ap<P, O, Q, A, K: KeyAuthority>(
        &self,
        radio: &mut Radio<P, O, Q, A>,
        peer: &ap::Peer<K>,
    ) -> Result<Option<Packet<P>>, Error>
    where
        O: DerefMut<Target = [OwnerSlot]>,
        Q: DerefMut<Target = [QueueSlot]>,
        A: DerefMut<Target = [PacketSlot<Packet<P>>]>,
    {
        self.check_ap(peer)?;
        self.drain_with(|queue| radio.drain_ap(peer, queue))
    }

    /// Return one queued packet while this station is paused for a key change.
    /// The original queue receipts remain usable after the exact pause ends.
    /// An empty FIFO does not establish that physical TX has drained.
    ///
    /// # Errors
    /// Foreign association, incomplete or closed queues, or stale pause.
    pub fn drain_paused_ap<P, O, Q, A, K: KeyAuthority>(
        &self,
        radio: &mut Radio<P, O, Q, A>,
        peer: &ap::Peer<K>,
        pause: PeerPause,
    ) -> Result<Option<Packet<P>>, Error>
    where
        O: DerefMut<Target = [OwnerSlot]>,
        Q: DerefMut<Target = [QueueSlot]>,
        A: DerefMut<Target = [PacketSlot<Packet<P>>]>,
    {
        self.check_ap(peer)?;
        if !self.ready() {
            return Err(Error::Admission);
        }
        // Validate the scheduler's live transaction, including its serial,
        // before removing anything, even when a different stop is active.
        if radio.ap_pause_drained(peer, pause)? {
            return Ok(None);
        }
        self.drain_stopped_with(|queue| radio.drain_ap(peer, queue))
    }

    /// Retire closed AP receipts only after original owners have joined.
    ///
    /// # Errors
    /// Foreign peer, open admission or outstanding queue/physical owner.
    pub fn retire_ap<P, O, Q, A, K: KeyAuthority>(
        &mut self,
        radio: &mut Radio<P, O, Q, A>,
        peer: &ap::Peer<K>,
    ) -> Result<(), Error>
    where
        O: DerefMut<Target = [OwnerSlot]>,
        Q: DerefMut<Target = [QueueSlot]>,
        A: DerefMut<Target = [PacketSlot<Packet<P>>]>,
    {
        self.check_ap(peer)?;
        self.retire_with(|queue| radio.retire_ap_queue(peer, queue))
    }
}
