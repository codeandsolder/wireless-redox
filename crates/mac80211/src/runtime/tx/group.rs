// SPDX-License-Identifier: GPL-2.0-only
//! AP interface-owned multicast/broadcast TX with the original group key.
//! Firmware-buffered traffic uses the common radio scheduler; host DTIM
//! buffering remains with the original AP power-save arena.

use super::{
    Error, GroupSource, Intent, Packet, Protection, Publication, Radio, Rejected, Reservation,
    Reserved, Route, key::KeyAuthority,
};
use crate::{
    ap::{BeaconIdentity, GroupOwner, lifecycle::ApLink},
    rx_security::{KeyEpoch, Scope},
    tx_scheduler::{OwnerId, OwnerSlot, PacketSlot, QueueId, QueueKey, QueueSlot, Traffic},
};
use core::ops::DerefMut;
use wireless_ieee80211::msdu::EthernetHeader;

/// Original group scheduler owner, retained by the AP link frontend.
#[derive(Debug)]
pub struct Group {
    source: GroupSource,
    start: BeaconIdentity,
    owner: OwnerId,
    route: Option<Route<GroupSource>>,
    closing: bool,
    control_protocol: u16,
    protected: bool,
}

impl Group {
    /// Original group source.
    #[must_use = "qualify the original self peer and link"]
    pub const fn source(&self) -> GroupSource {
        self.source
    }

    /// Original scheduler queue, once populated.
    #[must_use = "use the original group queue"]
    pub const fn route(&self) -> Option<Route<GroupSource>> {
        self.route
    }
}

/// Actual live AP link and borrowed group encryption authority.
#[derive(Debug)]
pub struct Link<'a, K, C, T> {
    /// Original scheduler owner.
    pub group: &'a Group,
    /// Original AP lifecycle.
    pub ap: &'a ApLink<C, T>,
    /// Original group key table, even on an open BSS.
    pub keys: &'a K,
    /// Selected original group key epoch.
    pub selected: Option<KeyEpoch>,
}

impl<K: KeyAuthority, C, T> Link<'_, K, C, T> {
    fn protection(&self, route: Route<GroupSource>) -> Result<Protection, Error> {
        let source = self.group.source;
        if self.ap.identity() != source.link
            || self.ap.beacon_identity() != Some(self.group.start)
            || self.group.route != Some(route)
        {
            return Err(Error::Stale);
        }
        if self.group.closing
            || !self.ap.data_allowed()
            || self
                .ap
                .active()
                .is_none_or(|config| config.group_owner != GroupOwner::Firmware)
        {
            return Err(Error::Admission);
        }
        if self.keys.scope()
            != (Scope::Group {
                peer: source.peer,
                link: source.key_link,
            })
            || !self.keys.available()
            || self.keys.receive_only()
        {
            return Err(Error::Protection);
        }
        match self.selected {
            Some(epoch) if self.keys.epoch(epoch.identity().index) == Some(epoch) => {
                if self.keys.software_tx() {
                    Ok(Protection::Software(epoch))
                } else {
                    Ok(Protection::Hardware(epoch))
                }
            }
            None if !self.group.protected => Ok(Protection::Clear),
            _ => Err(Error::Protection),
        }
    }
}

impl<P, O, Q, S> Radio<P, O, Q, S>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<Packet<P>>]>,
{
    /// Register the actual self peer and AP link once, without an AID.
    ///
    /// # Errors
    /// Foreign or duplicate link, or exhausted storage.
    pub fn register_group<C, T>(
        &mut self,
        ap: &ApLink<C, T>,
        source: GroupSource,
        control_protocol: u16,
        protected: bool,
    ) -> Result<Group, Error> {
        if control_protocol < 1536 {
            return Err(Error::Protocol);
        }
        if ap.identity() != source.link {
            return Err(Error::Stale);
        }
        let start = ap.beacon_identity().ok_or(Error::Admission)?;
        if !ap.data_allowed()
            || ap
                .active()
                .is_none_or(|config| config.group_owner != GroupOwner::Firmware)
        {
            return Err(Error::Admission);
        }
        Ok(Group {
            source,
            start,
            owner: self.scheduler.add_group(source.peer, source.link)?,
            route: None,
            closing: false,
            control_protocol,
            protected,
        })
    }

    /// Populate the interface-owned queue. Retry retains the same owner.
    ///
    /// # Errors
    /// Closed owner or exhausted queue arena.
    pub fn populate_group(&mut self, group: &mut Group) -> Result<(), Error> {
        if group.closing {
            return Err(Error::Admission);
        }
        if group.route.is_none() {
            let key = QueueKey {
                owner: group.owner,
                link: group.source.link.link().get(),
                traffic: Traffic::NonQos,
            };
            group.route = Some(Route {
                owner: key.owner,
                queue: self.scheduler.add_queue(key)?,
                source: group.source,
                link: key.link,
                traffic: key.traffic,
            });
        }
        Ok(())
    }

    /// Enqueue one actual Ethernet group packet to firmware buffering.
    ///
    /// # Errors
    /// Non-group destination, control protocol, unavailable key or admission.
    /// On rejection the packet is returned intact.
    pub fn enqueue_group<K: KeyAuthority, C, T>(
        &mut self,
        link: &Link<'_, K, C, T>,
        packet: P,
        header: impl FnOnce(&P) -> Option<EthernetHeader>,
        now: u64,
    ) -> Result<(), Rejected<P>> {
        let valid = (|| {
            let route = link.group.route.ok_or(Error::Stale)?;
            let header = header(&packet).ok_or(Error::Protocol)?;
            if header.destination[0] & 1 == 0 || header.protocol == link.group.control_protocol {
                return Err(Error::Protocol);
            }
            self.check_route(route)?;
            link.protection(route)?;
            Ok(route)
        })();
        match valid {
            Ok(route) => self.enqueue_admitted(route, packet, Intent::Ethernet, now),
            Err(reason) => Err(Rejected { reason, packet }),
        }
    }

    /// Reserve an original group packet after revalidating admission.
    ///
    /// # Errors
    /// Foreign queue, changed key or closed AP admission.
    pub fn reserve_group<K: KeyAuthority, C, T>(
        &mut self,
        link: &Link<'_, K, C, T>,
        queue: QueueId,
        estimate: impl FnOnce(&P) -> u32,
    ) -> Result<Reserved<P, GroupSource>, Error> {
        let route = self.selected_route(queue)?.group()?;
        link.protection(route)?;
        self.reserve_admitted(route, queue, estimate)
    }

    /// Prepare a physical attempt with the original group key epoch.
    ///
    /// # Errors
    /// Stale reservation or changed admission.
    pub fn prepare_group<K: KeyAuthority, C, T>(
        &self,
        link: &Link<'_, K, C, T>,
        reservation: Reservation<GroupSource>,
    ) -> Result<Publication<GroupSource>, Error> {
        self.prepare_admitted(reservation, link.protection(reservation.route)?)
    }

    /// Arm one original group publication under the same AP/RF gate.
    ///
    /// # Errors
    /// Changed key, admission, or physical attempt.
    pub fn arm_group<K: KeyAuthority, C, T>(
        &mut self,
        link: &Link<'_, K, C, T>,
        publication: &Publication<GroupSource>,
    ) -> Result<(), Error> {
        publication.verify(&self.prepare_group(link, publication.reservation)?)?;
        self.scheduler
            .arm_batch(&[publication.receipt])
            .map_err(Into::into)
    }

    /// Stop the exact AP multicast queues during a reversible GTK transition.
    /// # Errors
    /// Original owner is closed, stale, or already paused.
    pub fn pause_group(&mut self, group: &Group) -> Result<super::tx::PeerPause, Error> {
        self.scheduler.pause_owner(group.owner).map_err(Into::into)
    }

    /// Check the exact paused GTK scheduler ownership.
    /// # Errors
    /// Stale or foreign scheduler pause.
    pub fn group_pause_drained(
        &self,
        group: &Group,
        pause: super::tx::PeerPause,
    ) -> Result<bool, Error> {
        if pause.owner() != group.owner {
            return Err(Error::Stale);
        }
        self.scheduler.pause_drained(pause).map_err(Into::into)
    }

    /// Check that only unreserved Ethernet packets remain on the paused
    /// multicast queues. These acquire protection at publication.
    /// # Errors
    /// Stale or foreign scheduler pause.
    pub fn group_pause_quiescent(
        &self,
        group: &Group,
        pause: super::tx::PeerPause,
    ) -> Result<bool, Error> {
        if pause.owner() != group.owner {
            return Err(Error::Stale);
        }
        self.scheduler.pause_quiescent(pause).map_err(Into::into)
    }

    /// Resume the same multicast queues after the terminal GTK result.
    /// # Errors
    /// Stale or foreign scheduler pause.
    pub fn resume_group(
        &mut self,
        group: &Group,
        pause: super::tx::PeerPause,
        now: u64,
    ) -> Result<(), Error> {
        if pause.owner() != group.owner {
            return Err(Error::Stale);
        }
        self.scheduler.resume_owner(pause, now).map_err(Into::into)
    }

    /// Seal original group admission before drain.
    ///
    /// # Errors
    /// Stale owner.
    pub fn close_group(&mut self, group: &mut Group) -> Result<(), Error> {
        self.scheduler.close_owner(group.owner)?;
        group.closing = true;
        Ok(())
    }

    /// Return one original queued owner for terminal retirement.
    ///
    /// # Errors
    /// Original queue is stale or still open.
    pub fn drain_group(&mut self, group: &Group) -> Result<Option<Packet<P>>, Error> {
        group
            .route
            .map_or(Ok(None), |route| self.drain_owner(group.owner, route.queue))
    }

    /// Retire the exact closed and drained group owner.
    ///
    /// # Errors
    /// Stale owner or outstanding physical/queue credits.
    pub fn retire_group(&mut self, group: &mut Group) -> Result<(), Error> {
        if !group.closing {
            return Err(Error::Admission);
        }
        if let Some(route) = group.route {
            self.retire_owner_queue(group.owner, route.queue)?;
            group.route = None;
        }
        self.scheduler.retire_owner(group.owner).map_err(Into::into)
    }
}
