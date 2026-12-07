// SPDX-License-Identifier: GPL-2.0-only
//! Original link queue receipts, with bounded registration and retirement.
//!
//! The scheduler remains the sole packet/queue owner. This index retains
//! only the exact allocated routes, so partial setup and physical drain
//! cannot lose a queue identity or confuse legacy and MLD link zero.

use core::ops::DerefMut;
use wireless_ieee80211::qos::Tid;

use super::{Error, Packet, Peer, Radio, Route, key::KeyAuthority};
use crate::{
    mlme::{RxLink, Station},
    tx_scheduler::{
        OwnerId, OwnerSlot, PacketSlot, PriorityInput, QosMap, QueueSlot, Traffic, Wmm,
    },
};

/// Maximum queue receipts needed for eight data and eight control classes.
pub const LINK_QUEUES: usize = 16;

/// Original per-link queue index.
#[derive(Debug)]
pub struct LinkQueues<S> {
    owner: OwnerId,
    source: RxLink,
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
        let count = if qos { LINK_QUEUES } else { 2 };
        if routes.len() != count || routes.iter().any(Option::is_some) {
            return Err(Error::Queue(crate::tx_scheduler::Error::Invalid));
        }
        Ok(Self {
            owner: peer.owner(),
            source: RxLink {
                connection,
                id: link,
                lifetime: link_owner.lifetime,
            },
            qos,
            closed: false,
            routes,
        })
    }

    /// Exact MLME link selected at registration.
    #[must_use = "retain the original connection and link lifetime"]
    pub const fn source(&self) -> RxLink {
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

    fn check<K: KeyAuthority>(&self, peer: &Peer<K>) -> Result<(), Error> {
        if self.owner != peer.owner() || self.source.connection != peer.connection() {
            return Err(Error::Stale);
        }
        Ok(())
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

    /// Allocate every exact queue, preserving partial original receipts
    /// when the scheduler rejects the next allocation. Retry does not
    /// create a second queue for an already allocated class.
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
        if self.closed {
            return Err(Error::Admission);
        }
        for (index, slot) in self.routes.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(radio.add_queue(
                    peer,
                    station,
                    self.source.id,
                    Self::traffic(self.qos, index),
                )?);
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
    ) -> Result<Route, Error> {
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

    /// Match an already selected exact queue and original link.
    #[must_use = "resolve only original live queue receipts"]
    pub fn contains(&self, route: Route) -> bool {
        self.ready() && self.routes.contains(&Some(route))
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

    /// Return one original software packet for disposal outside locks.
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
        if !self.closed {
            return Err(Error::Admission);
        }
        for route in self.routes.iter().flatten() {
            if let Some(packet) = radio.drain(peer, route.queue())? {
                return Ok(Some(packet));
            }
        }
        Ok(None)
    }

    /// Retire the exact closed set after physical drain. A busy receipt
    /// stays in the original slot, while successfully joined slots clear.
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
        if !self.closed {
            return Err(Error::Admission);
        }
        let mut failure = None;
        for slot in self.routes.iter_mut() {
            if let Some(route) = *slot {
                match radio.retire_queue(peer, route.queue()) {
                    Ok(()) => *slot = None,
                    Err(error) => failure = Some(error),
                }
            }
        }
        failure.map_or(Ok(()), Err)
    }
}
