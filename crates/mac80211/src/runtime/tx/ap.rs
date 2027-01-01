// SPDX-License-Identifier: GPL-2.0-only
//! AP unicast data/control admission into the original radio scheduler.
//!
//! The AP association and AID, power-save station, native peer/key owner
//! and AP link are distinct real authorities. A station connection ID is
//! never fabricated to schedule AP traffic.

use super::{
    ApSource, ControlOptions, Error, Intent, Packet, PeerSecurity, PortPolicy, Protection,
    Publication, Radio, Rejected, Reservation, Reserved, Route, SequenceRange, SequenceSource,
    key::{HardwareKeys, KeyAuthority},
};
use crate::{
    ap::{
        buffer::Storage,
        lifecycle::{AccessPoint, ApLink, Association, LinkIdentity},
        port::Port,
        power_save::Station,
    },
    rx_data,
    rx_security::Keys,
    tx_scheduler::{
        OwnerId, OwnerSlot, PacketSlot, QueueId, QueueKey, QueueSlot, StopReason, Traffic,
    },
};
use core::{
    num::{NonZeroU16, NonZeroU64},
    ops::DerefMut,
};
use wireless_ieee80211::msdu::EthernetHeader;

/// Original AP peer registration. The lifetime is the actual unique
/// native station/key incarnation, shared across every link.
#[derive(Clone, Copy, Debug)]
pub struct Spec {
    /// Original logical AP association.
    pub association: Association,
    /// Original nonreusable native peer incarnation.
    pub lifetime: NonZeroU64,
    /// Ethernet destination of this logical unicast peer.
    pub address: [u8; 6],
    /// Negotiated control-port and pairwise protection policy.
    pub policy: PortPolicy,
    /// Original exclusive sequence authority of every TID.
    pub sequences: [SequenceSource; 16],
}

/// One AP association's pairwise security and radio scheduler authority.
///
/// The existing AP lifecycle and PS station retain their own original
/// association registration; this owner holds no second AID or PS table.
#[derive(Debug)]
pub struct Peer<K> {
    association: Association,
    lifetime: NonZeroU64,
    owner: OwnerId,
    address: [u8; 6],
    security: PeerSecurity<K>,
    closing: bool,
}

impl<K: KeyAuthority> Peer<K> {
    /// Original logical association.
    #[must_use = "match the actual AP association"]
    pub const fn association(&self) -> Association {
        self.association
    }

    /// Original key/physical peer incarnation.
    #[must_use = "retain through physical peer deletion"]
    pub const fn lifetime(&self) -> NonZeroU64 {
        self.lifetime
    }

    /// Exact shared radio scheduler owner.
    #[must_use = "route original scheduler accounting"]
    pub const fn owner(&self) -> OwnerId {
        self.owner
    }

    /// Actual logical Ethernet destination.
    #[must_use = "qualify the original unicast packet"]
    pub const fn address(&self) -> [u8; 6] {
        self.address
    }

    /// Negotiated control-port and protection policy.
    #[must_use = "use the original negotiated policy"]
    pub const fn policy(&self) -> PortPolicy {
        self.security.policy
    }

    /// Actual key authority, not a second installed key table.
    #[must_use = "validate actual key programming epochs"]
    pub const fn keys(&self) -> &K {
        &self.security.keys
    }

    /// Borrow the original programming owner under control serialization.
    pub const fn keys_mut(&mut self) -> &mut K {
        &mut self.security.keys
    }

    /// Select only a definitively programmed pairwise key.
    ///
    /// # Errors
    /// Missing, stale or receive-only key authority.
    pub fn select_key(&mut self, index: Option<u8>) -> Result<(), Error> {
        self.security.select_key(index)
    }

    /// Current selected programming epoch for the sole external port owner.
    #[must_use = "qualify the actual controlled-port operation"]
    pub const fn selected_key(&self) -> Option<crate::rx_security::KeyEpoch> {
        self.security.selected_key
    }
}

impl Peer<HardwareKeys> {
    /// Close all TX admission before borrowing the actual hardware table.
    pub const fn revoke_hardware_keys(&mut self) {
        self.security.revoke();
    }

    /// Refresh the original hardware projection after definite programming.
    ///
    /// # Errors
    /// Foreign, unavailable or multiple active hardware data keys.
    pub fn refresh_hardware_keys<M>(&mut self, keys: &Keys<M>) -> Result<(), Error> {
        self.security.refresh(keys)
    }
}

/// Actual live AP link and original peer/PS owners, borrowed under the
/// same frontend serialization as RF and physical producer admission.
#[derive(Debug)]
pub struct Link<'a, K, C, T, A, L> {
    /// Original AP lifecycle and shared association/TIM authority.
    pub ap: &'a AccessPoint<C, T, A, L>,
    /// Original scheduler and key owner.
    pub peer: &'a Peer<K>,
    /// The original AP controlled port, owned by the association frontend.
    pub port: &'a Port,
    /// Original PS station registration; no parallel sleep flag.
    pub power_save: &'a Station,
    /// Exact AP link incarnation.
    pub identity: LinkIdentity,
}

// A live link is a borrow of the original owners, not another owner.
// Copying the projection does not require the underlying storage or keys
// to be cloneable.
impl<K, C, T, A, L> Copy for Link<'_, K, C, T, A, L> {}

impl<K, C, T, A, L> Clone for Link<'_, K, C, T, A, L> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K: KeyAuthority, C, T, A, L> Link<'_, K, C, T, A, L>
where
    A: Storage<Option<NonZeroU64>>,
    L: Storage<Option<ApLink<C, T>>>,
{
    pub(super) fn source(&self) -> Result<ApSource, Error> {
        let association = self.peer.association;
        self.ap
            .validate_association(association)
            .map_err(|_| Error::Stale)?;
        self.ap.link(self.identity).map_err(|_| Error::Stale)?;
        if !self
            .port
            .matches(association, self.peer.lifetime, self.peer.policy())
            || self.power_save.association() != association
            || self.identity.interface() != association.interface()
        {
            return Err(Error::Stale);
        }
        Ok(ApSource {
            association,
            link: self.identity,
        })
    }

    fn check(&self, route: Route<ApSource>) -> Result<(), Error> {
        if route.source() != self.source()?
            || route.owner() != self.peer.owner
            || route.link() != self.identity.link().get()
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn active(&self) -> Result<(), Error> {
        if self.peer.closing
            || !self
                .ap
                .link(self.identity)
                .map_err(|_| Error::Stale)?
                .data_allowed()
        {
            return Err(Error::Admission);
        }
        Ok(())
    }

    fn protection(&self, control: bool, intent: Intent) -> Result<Protection, Error> {
        self.active()?;
        self.port.admit(
            self.peer.association,
            control,
            matches!(
                intent,
                Intent::Control {
                    no_encrypt: true,
                    ..
                }
            ),
            self.peer.keys(),
            self.peer.selected_key(),
        )
    }

    fn admit(&self, route: Route<ApSource>, intent: Intent) -> Result<Protection, Error> {
        self.check(route)?;
        let protection = self.protection(route.control(), intent)?;
        if !self.power_save.ordinary_tx() {
            return Err(Error::Queue(crate::tx_scheduler::Error::Stopped));
        }
        Ok(protection)
    }

    fn admit_packet(&self, route: Route<ApSource>, intent: Intent) -> Result<Protection, Error> {
        let protection = self.admit(route, intent)?;
        if intent == Intent::ForwardedControl && !self.port.authorized() {
            return Err(Error::Admission);
        }
        Ok(protection)
    }

    /// Live receive authorization from the same key and association owner.
    /// A sleeping peer can still receive control or transmit a trigger;
    /// TX power-save dispatch is not a receive admission decision.
    ///
    /// # Errors
    /// Stale association/link or closed AP data admission.
    pub fn receive_policy(&self) -> Result<(rx_data::Port, rx_data::Cleartext), Error> {
        self.source()?;
        self.active()?;
        self.port.receive(self.peer.association)
    }
}

impl<P, O, Q, S> Radio<P, O, Q, S>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<Packet<P>>]>,
{
    /// Register the actual AP peer in this radio's existing scheduler.
    ///
    /// # Errors
    /// Invalid association/address/key scope or exhausted/duplicate owner.
    pub fn register_ap<C, T, K: KeyAuthority>(
        &mut self,
        ap: &AccessPoint<
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        spec: Spec,
        keys: K,
    ) -> Result<Peer<K>, Error> {
        ap.validate_association(spec.association)
            .map_err(|_| Error::Stale)?;
        if spec.address == [0; 6] || spec.address[0] & 1 != 0 {
            return Err(Error::Protocol);
        }
        let security = PeerSecurity::new(spec.lifetime, spec.policy, keys)?;
        Ok(Peer {
            association: spec.association,
            lifetime: spec.lifetime,
            owner: self.scheduler.add_peer(
                spec.lifetime,
                crate::tx_scheduler::PeerAssociation::Ap(spec.association),
                spec.sequences,
            )?,
            address: spec.address,
            security,
            closing: false,
        })
    }

    /// Register one actual AP link/traffic queue, in the same scheduler
    /// storage and airtime domain as station-mode queues.
    ///
    /// # Errors
    /// Foreign association, closed peer, management or exhausted storage.
    pub fn add_ap_queue<C, T, K: KeyAuthority>(
        &mut self,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        traffic: Traffic,
    ) -> Result<Route<ApSource>, Error> {
        let source = link.source()?;
        if link.peer.closing || traffic == Traffic::Management {
            return Err(Error::Admission);
        }
        let key = QueueKey {
            owner: link.peer.owner,
            link: link.identity.link().get(),
            traffic,
        };
        let queue = self.scheduler.add_queue(key)?;
        Ok(Route {
            owner: key.owner,
            queue,
            source,
            link: key.link,
            traffic,
        })
    }

    /// Enqueue actual unicast Ethernet using the transmitting AP's address.
    /// Only control-port traffic with that source can use a closed port.
    /// Host sleeping peers retain owners in the existing PS arena instead.
    ///
    /// # Errors
    /// Foreign destination/protocol, closed admission or scheduler capacity;
    /// returns the original packet without mutation.
    pub fn enqueue_ap<C, T, K: KeyAuthority>(
        &mut self,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        route: Route<ApSource>,
        packet: P,
        header: impl FnOnce(&P) -> Option<EthernetHeader>,
        local_address: [u8; 6],
        now: u64,
    ) -> Result<(), Rejected<P>> {
        let Some(header) = header(&packet) else {
            return Err(Rejected {
                reason: Error::Protocol,
                packet,
            });
        };
        let intent = if route.control() && header.source != local_address {
            Intent::ForwardedControl
        } else {
            Intent::Ethernet
        };
        self.enqueue_ap_intent(link, route, packet, |_| Some(header), (now, intent))
    }

    /// Enqueue actual AP control-port traffic with original netlink intent.
    ///
    /// # Errors
    /// Invalid route, protocol, destination, policy or scheduler capacity;
    /// retains the original packet and does not commit notification credit.
    pub fn enqueue_ap_control<C, T, K: KeyAuthority>(
        &mut self,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        route: Route<ApSource>,
        packet: P,
        header: impl FnOnce(&P) -> Option<EthernetHeader>,
        options: ControlOptions,
    ) -> Result<(), Rejected<P>> {
        self.enqueue_ap_intent(
            link,
            route,
            packet,
            header,
            (
                options.now_us,
                Intent::Control {
                    no_encrypt: options.no_encrypt,
                    cookie: options.cookie,
                },
            ),
        )
    }

    fn enqueue_ap_intent<C, T, K: KeyAuthority>(
        &mut self,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        route: Route<ApSource>,
        packet: P,
        header: impl FnOnce(&P) -> Option<EthernetHeader>,
        (now, intent): (u64, Intent),
    ) -> Result<(), Rejected<P>> {
        let valid = self.check_route(route).and_then(|()| {
            let header = header(&packet).ok_or(Error::Protocol)?;
            if header.destination != link.peer.address
                || (header.protocol == link.peer.security.policy.ethertype) != route.control()
                || matches!(intent, Intent::Control { .. })
                    && !route.control()
                    && header.protocol != 0x88c7
            {
                return Err(Error::Protocol);
            }
            link.admit_packet(route, intent).map(|_| ())
        });
        if let Err(reason) = valid {
            return Err(Rejected { reason, packet });
        }
        self.enqueue_admitted(route, packet, intent, now)
    }

    /// Reserve the original selected AP queue owner from the shared scheduler.
    ///
    /// # Errors
    /// Foreign or stopped queue, changed PS/port/key admission.
    pub fn reserve_ap<C, T, K: KeyAuthority>(
        &mut self,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        queue: QueueId,
        estimate: impl FnOnce(&P) -> u32,
    ) -> Result<Reserved<P, ApSource>, Error> {
        let head = self.scheduler.head(queue)?;
        let route = head.route.ap()?;
        // A forwarded control packet that lost authorization must still
        // reach preparation for retirement so it cannot block local EAPOL.
        link.admit(route, head.intent)?;
        self.reserve_admitted(route, queue, estimate)
    }

    /// Allocate actual host MPDU sequence geometry for the AP peer.
    ///
    /// # Errors
    /// Stale or unauthorized reservation, wrong sequence owner or geometry.
    pub fn assign_ap_sequences<C, T, K: KeyAuthority>(
        &mut self,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        reservation: Reservation<ApSource>,
        count: NonZeroU16,
    ) -> Result<SequenceRange, Error> {
        link.admit_packet(reservation.route, reservation.intent)?;
        self.assign_admitted(reservation, count)
    }

    /// Bind one immutable AP physical attempt before DMA staging.
    ///
    /// # Errors
    /// Foreign, closed or changed admission, invalid reservation or key.
    pub fn prepare_ap<C, T, K: KeyAuthority>(
        &self,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        reservation: Reservation<ApSource>,
    ) -> Result<Publication<ApSource>, Error> {
        let protection = link.admit_packet(reservation.route, reservation.intent)?;
        self.prepare_admitted(reservation, protection)
    }

    /// Revalidate the actual AP association, PS and key authority.
    ///
    /// # Errors
    /// Any changed admission or exact physical attempt.
    pub fn validate_ap<C, T, K: KeyAuthority>(
        &self,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        publication: &Publication<ApSource>,
    ) -> Result<(), Error> {
        publication.verify(&self.prepare_ap(link, publication.reservation)?)
    }

    /// Atomically arm an actual batch of AP attempts, resolving each original
    /// peer and link separately. The frontend keeps RF and physical
    /// serialization through the producer update.
    ///
    /// # Errors
    /// Stale, duplicate or unqualified attempt; no partial arming.
    pub fn arm_ap_batch<'a, C: 'a, T: 'a, K: KeyAuthority + 'a, A, L, R>(
        &mut self,
        items: &[R],
        publication_of: impl Fn(&R) -> &Publication<ApSource>,
        mut resolve: impl FnMut(&R) -> Result<Link<'a, K, C, T, A, L>, Error>,
    ) -> Result<(), Error>
    where
        A: Storage<Option<NonZeroU64>> + 'a,
        L: Storage<Option<ApLink<C, T>>> + 'a,
    {
        for item in items {
            self.validate_ap(&resolve(item)?, publication_of(item))?;
        }
        self.scheduler
            .arm_batch_by(items, |item| publication_of(item).receipt)
            .map_err(Into::into)
    }

    /// Synchronize independent authorization and host PS stop reasons.
    /// Never clear a BA, RF, physical credit or recovery stop.
    ///
    /// # Errors
    /// Foreign or stale route or scheduler failure.
    pub fn synchronize_ap<C, T, K: KeyAuthority>(
        &mut self,
        link: &Link<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        route: Route<ApSource>,
        now: u64,
    ) -> Result<(), Error> {
        self.check_route(route)?;
        link.check(route)?;
        self.scheduler.stop_queue(
            route.queue,
            StopReason::Authorization,
            link.protection(route.control(), Intent::Ethernet).is_err(),
            now,
        )?;
        self.scheduler.stop_queue(
            route.queue,
            StopReason::PowerSave,
            !link.power_save.ordinary_tx(),
            now,
        )?;
        Ok(())
    }

    /// Stop the original AP station's queues during a reversible key transition.
    /// # Errors
    /// Original owner is closed, stale, or already paused.
    pub fn pause_ap<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
    ) -> Result<super::tx::PeerPause, Error> {
        self.scheduler.pause_owner(peer.owner).map_err(Into::into)
    }

    /// Check the exact paused station's scheduler ownership.
    /// # Errors
    /// Stale or foreign scheduler pause.
    pub fn ap_pause_drained<K: KeyAuthority>(
        &self,
        peer: &Peer<K>,
        pause: super::tx::PeerPause,
    ) -> Result<bool, Error> {
        if pause.owner() != peer.owner {
            return Err(Error::Stale);
        }
        self.scheduler.pause_drained(pause).map_err(Into::into)
    }

    /// Resume the same AP station's queues after the terminal key result.
    /// # Errors
    /// Stale or foreign scheduler pause.
    pub fn resume_ap<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        pause: super::tx::PeerPause,
        now: u64,
    ) -> Result<(), Error> {
        if pause.owner() != peer.owner {
            return Err(Error::Stale);
        }
        self.scheduler.resume_owner(pause, now).map_err(Into::into)
    }

    /// Close original scheduler admission; the frontend closes its port.
    ///
    /// # Errors
    /// Stale original scheduler peer.
    pub fn close_ap<K: KeyAuthority>(&mut self, peer: &mut Peer<K>) -> Result<(), Error> {
        peer.closing = true;
        self.scheduler.close_owner(peer.owner).map_err(Into::into)
    }

    /// Enumerate original AP peer queues during teardown.
    ///
    /// # Errors
    /// Stale peer.
    pub fn ap_queues<K: KeyAuthority>(
        &self,
        peer: &Peer<K>,
    ) -> Result<impl Iterator<Item = QueueId> + '_, Error> {
        self.scheduler.owner_queues(peer.owner).map_err(Into::into)
    }

    /// Drain one stopped or closed AP FIFO, retaining the original packet.
    ///
    /// # Errors
    /// Foreign queue or open admission.
    pub fn drain_ap<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        queue: QueueId,
    ) -> Result<Option<Packet<P>>, Error> {
        self.drain_owner(peer.owner, queue)
    }

    /// Retire the exact drained AP queue.
    ///
    /// # Errors
    /// Foreign queue, retained selections or physical owners.
    pub fn retire_ap_queue<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        queue: QueueId,
    ) -> Result<(), Error> {
        self.retire_owner_queue(peer.owner, queue)
    }

    /// Retire a closed, drained original AP scheduler owner; return its
    /// actual key authority. AP AID and PS retirement remain separate
    /// original ownership joins.
    ///
    /// # Errors
    /// Stale or not drained; retains the original peer on rejection.
    pub fn retire_ap<K: KeyAuthority>(&mut self, peer: &mut Option<Peer<K>>) -> Result<K, Error> {
        let owner = peer.as_ref().ok_or(Error::Stale)?.owner;
        self.scheduler.retire_owner(owner)?;
        Ok(peer.take().ok_or(Error::Stale)?.security.keys)
    }
}
