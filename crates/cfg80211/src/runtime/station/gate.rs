// SPDX-License-Identifier: GPL-2.0-only
//! Borrow the original station TX authorities under one platform lock.

use super::{LinkBinding, Publication, mac_error};
use crate::{
    dispatch::{Error, Result},
    inventory::{ProfileSource, Registry},
    regulatory::{self as rf, PolicyProvider},
    runtime::control_port,
};
use core::{
    num::{NonZeroU16, NonZeroU64},
    ops::DerefMut,
};
use wireless_ieee80211::msdu::EthernetHeader;
use wireless_mac80211::runtime::tx::key::KeyAuthority;
use wireless_mac80211::{
    mlme,
    runtime::tx::{self as mac, Peer, Radio, Route},
    tx_scheduler::{OwnerSlot, PacketSlot, QueueId, QueueSlot},
};

/// Original packet returned without ownership transfer on failed admission.
#[derive(Debug)]
pub struct Rejected<P> {
    /// Actual RF, inventory or MAC rejection.
    pub reason: Error,
    /// Original packet.
    pub packet: P,
}

impl<P> From<mac::Rejected<P>> for Rejected<P> {
    fn from(rejected: mac::Rejected<P>) -> Self {
        Self {
            reason: mac_error(rejected.reason),
            packet: rejected.packet,
        }
    }
}

/// Actual live peer and station with the retained RF/inventory binding.
#[derive(Debug)]
pub struct TxLink<'a, K> {
    /// Original link binding.
    pub binding: LinkBinding,
    /// Original pairwise key owner.
    pub peer: &'a Peer<K>,
    /// Original station.
    pub station: &'a mlme::Station,
}

/// A scoped borrow, not another owner or lock.
///
/// Hold the platform's serialization through admission, and reacquire it at staging/doorbell.
/// The two clock values are milliseconds (RF) and microseconds (scheduler).
#[derive(Debug)]
pub struct Gate<'a, 'i, 'r, I, R, P, O, Q, S> {
    registry: &'a Registry<'i, I>,
    rf: &'a mut rf::Owner<'r, R>,
    radio: &'a mut Radio<P, O, Q, S>,
    clock: (u64, u64),
}

impl<'a, 'i, 'r, I, R, P, O, Q, S> Gate<'a, 'i, 'r, I, R, P, O, Q, S>
where
    I: ProfileSource,
    R: PolicyProvider,
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<mac::Packet<P>>]>,
{
    /// Borrow the already-serialized original authorities.
    #[must_use = "use the gate while holding platform serialization"]
    pub const fn new(
        registry: &'a Registry<'i, I>,
        rf: &'a mut rf::Owner<'r, R>,
        radio: &'a mut Radio<P, O, Q, S>,
        clock: (u64, u64),
    ) -> Self {
        Self {
            registry,
            rf,
            radio,
            clock,
        }
    }

    fn validate<K: KeyAuthority>(&mut self, link: &TxLink<'_, K>, route: Route) -> Result<()> {
        link.binding
            .validate(self.registry, self.rf, link.station, route, self.clock.0)?;
        Ok(())
    }

    /// Enqueue the original Ethernet owner, including ordinary Ethernet
    /// control-port traffic, only while both RF and MAC admission are live.
    ///
    /// # Errors
    /// Returns the original packet on any invalid authority or queue failure.
    pub fn enqueue<K: KeyAuthority>(
        &mut self,
        link: &TxLink<'_, K>,
        route: Route,
        packet: P,
        header: impl FnOnce(&P) -> Option<EthernetHeader>,
    ) -> core::result::Result<(), Rejected<P>> {
        if let Err(reason) = self.validate(link, route) {
            return Err(Rejected { reason, packet });
        }
        self.radio
            .enqueue(link.peer, link.station, route, packet, header, self.clock.1)
            .map_err(Into::into)
    }

    /// Admit a qualified netlink control-port request through the same gate.
    ///
    /// # Errors
    /// Returns the original skb on stale RF, interface, MLME or queue state.
    // Keep RF admission separate from the caller owning packet and status credit.
    #[inline(never)]
    pub fn enqueue_control<K: KeyAuthority>(
        &mut self,
        link: &TxLink<'_, K>,
        qualified: &control_port::Transmit<'_>,
        packet: P,
        header: impl FnOnce(&P) -> Option<EthernetHeader>,
        cookie: Option<NonZeroU64>,
    ) -> core::result::Result<(), Rejected<P>> {
        let route = qualified.route();
        if let Err(reason) = self.validate(link, route) {
            return Err(Rejected { reason, packet });
        }
        control_port::enqueue(
            self.radio,
            &control_port::Link {
                station: link.station,
                peer: link.peer,
                source: route.source(),
            },
            qualified,
            packet,
            header,
            cookie,
            self.clock.1,
        )
        .map_err(Into::into)
    }

    /// Reserve a selected queue's exact original packet before encapsulation.
    /// The caller retains the original packet and receipt until preparation,
    /// cancellation or physical publication.
    ///
    /// # Errors
    /// Occupied output slot, stale RF or MAC owner, or rejected reservation.
    pub fn reserve<K: KeyAuthority>(
        &mut self,
        link: &TxLink<'_, K>,
        queue: QueueId,
        estimate: impl FnOnce(&P) -> u32,
        slot: &mut Option<mac::Reserved<P>>,
    ) -> Result<mac::Reservation> {
        if slot.is_some() {
            return Err(Error::BUSY);
        }
        let route = self.radio.route(queue).map_err(mac_error)?;
        self.validate(link, route)?;
        let reserved = self
            .radio
            .reserve(link.peer, link.station, queue, estimate)
            .map_err(mac_error)?;
        let reservation = reserved.reservation();
        *slot = Some(reserved);
        Ok(reservation)
    }

    /// Assign actual host MPDU geometry after encapsulation planning.
    ///
    /// # Errors
    /// Stale RF/MAC permission, wrong sequence owner or invalid geometry.
    pub fn assign_sequences<K: KeyAuthority>(
        &mut self,
        link: &TxLink<'_, K>,
        reservation: mac::Reservation,
        count: NonZeroU16,
    ) -> Result<mac::SequenceRange> {
        self.validate(link, reservation.route())?;
        self.radio
            .assign_sequences(link.peer, link.station, reservation, count)
            .map_err(mac_error)
    }

    /// Prepare physical metadata after the actual sequence owner is known.
    ///
    /// # Errors
    /// Stale RF/MAC permission or unassigned host sequence geometry.
    pub fn prepare<K: KeyAuthority>(
        &mut self,
        link: &TxLink<'_, K>,
        reservation: mac::Reservation,
    ) -> Result<Publication> {
        link.binding.prepare(
            self.registry,
            self.rf,
            self.radio,
            (link.peer, link.station),
            reservation,
            self.clock.0,
        )
    }

    /// Revalidate the actual driver's retained metadata, not copied arrays.
    ///
    /// # Errors
    /// Atomic rejection if any original receipt or live authority is invalid.
    pub fn arm_batch<'b, K: KeyAuthority + 'b, T>(
        &mut self,
        items: &[T],
        publication_of: impl Fn(&T) -> &Publication,
        resolve: impl FnMut(Route) -> Result<(&'b Peer<K>, &'b mlme::Station)>,
    ) -> Result<()> {
        super::arm_batch(
            self.registry,
            self.rf,
            self.radio,
            items,
            publication_of,
            self.clock.0,
            resolve,
        )
    }
}
