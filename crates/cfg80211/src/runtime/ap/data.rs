// SPDX-License-Identifier: GPL-2.0-only
//! AP unicast TX through the original inventory, RF and MAC authorities.

use super::Binding;
use crate::{
    dispatch::{Error, Result},
    inventory::{ProfileSource, Registry},
    regulatory::{self as rf, Grant, PolicyProvider},
    runtime::station::{Rejected, mac_error},
};
use core::{
    borrow::Borrow,
    num::{NonZeroU16, NonZeroU64},
    ops::DerefMut,
};
use wireless_ieee80211::msdu::EthernetHeader;
use wireless_mac80211::{
    ap::{buffer::Storage, lifecycle::ApLink},
    runtime::tx::{self as mac, ApSource, Radio, Route, ap, key::KeyAuthority},
    tx_scheduler::{OwnerSlot, PacketSlot, QueueId, QueueSlot},
};

/// Original AP link, association, power-save and security authorities.
#[derive(Debug)]
pub struct DataLink<'a, K, C, T, A, L> {
    /// Original inventory/RF binding.
    pub binding: Binding,
    /// Original MAC and AP lifecycle authorities.
    pub shared: ap::Link<'a, K, C, T, A, L>,
}

/// Immutable AP publication qualification, retained across DMA preparation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "retain through physical publication or exact rollback"]
pub struct DataPublication {
    binding: Binding,
    peer: NonZeroU64,
    grant: Grant,
    mac: mac::Publication<ApSource>,
}

impl DataPublication {
    /// Exact RF power, geometry and grant used for physical preparation.
    #[must_use = "program the actual qualified RF constraints"]
    pub const fn grant(self) -> Grant {
        self.grant
    }

    /// Original MAC publication receipt.
    #[must_use = "retire the original scheduler owner"]
    pub const fn mac(self) -> mac::Publication<ApSource> {
        self.mac
    }

    /// Original AP route.
    #[must_use = "qualify the original association and link"]
    pub const fn route(self) -> Route<ApSource> {
        self.mac.route()
    }
}

/// Scoped AP data gate; hold the original platform serialization through
/// physical producer visibility.
#[derive(Debug)]
pub struct DataGate<'a, 'i, 'r, I, R, P, O, Q, S> {
    registry: &'a Registry<'i, I>,
    rf: &'a mut rf::Owner<'r, R>,
    radio: &'a mut Radio<P, O, Q, S>,
    clock: (u64, u64),
}

impl<'a, 'i, 'r, I, R, P, O, Q, S> DataGate<'a, 'i, 'r, I, R, P, O, Q, S>
where
    I: ProfileSource,
    R: PolicyProvider,
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<mac::Packet<P>>]>,
{
    /// Borrow the original serialized authorities, using RF milliseconds
    /// and scheduler microseconds.
    #[must_use = "keep platform serialization through the gate"]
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

    fn validate<C: Borrow<Grant>, T, K: KeyAuthority>(
        &mut self,
        link: &DataLink<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        route: Route<ApSource>,
    ) -> Result<Grant> {
        qualify(self.registry, self.rf, link, route, self.clock.0)
    }

    /// Enqueue the original Ethernet owner, including Ethernet control-port
    /// traffic, only while AP inventory, RF and MAC admission are live.
    ///
    /// # Errors
    /// Returns the original packet on any invalid authority or queue failure.
    pub fn enqueue<C: Borrow<Grant>, T, K: KeyAuthority>(
        &mut self,
        link: &DataLink<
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
    ) -> core::result::Result<(), Rejected<P>> {
        if let Err(reason) = self.validate(link, route) {
            return Err(Rejected { reason, packet });
        }
        self.radio
            .enqueue_ap(&link.shared, route, packet, header, self.clock.1)
            .map_err(Into::into)
    }

    /// Reserve the original selected AP queue packet.
    ///
    /// # Errors
    /// Occupied output slot, stale RF/MAC owner or rejected reservation.
    pub fn reserve<C: Borrow<Grant>, T, K: KeyAuthority>(
        &mut self,
        link: &DataLink<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        queue: QueueId,
        estimate: impl FnOnce(&P) -> u32,
        slot: &mut Option<mac::Reserved<P, ApSource>>,
    ) -> Result<mac::Reservation<ApSource>> {
        if slot.is_some() {
            return Err(Error::BUSY);
        }
        let route = self
            .radio
            .selected_route(queue)
            .and_then(|route| route.ap())
            .map_err(mac_error)?;
        self.validate(link, route)?;
        let reserved = self
            .radio
            .reserve_ap(&link.shared, queue, estimate)
            .map_err(mac_error)?;
        let reservation = reserved.reservation();
        *slot = Some(reserved);
        Ok(reservation)
    }

    /// Assign actual host MPDU geometry after encapsulation planning.
    ///
    /// # Errors
    /// Stale RF/MAC permission, wrong sequence owner or geometry.
    pub fn assign_sequences<C: Borrow<Grant>, T, K: KeyAuthority>(
        &mut self,
        link: &DataLink<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        reservation: mac::Reservation<ApSource>,
        count: NonZeroU16,
    ) -> Result<mac::SequenceRange> {
        self.validate(link, reservation.route())?;
        self.radio
            .assign_ap_sequences(&link.shared, reservation, count)
            .map_err(mac_error)
    }

    /// Prepare physical metadata only after both authorities validate.
    ///
    /// # Errors
    /// Stale RF/MAC permission or unassigned sequence geometry.
    pub fn prepare<C: Borrow<Grant>, T, K: KeyAuthority>(
        &mut self,
        link: &DataLink<
            '_,
            K,
            C,
            T,
            impl Storage<Option<NonZeroU64>>,
            impl Storage<Option<ApLink<C, T>>>,
        >,
        reservation: mac::Reservation<ApSource>,
    ) -> Result<DataPublication> {
        let grant = self.validate(link, reservation.route())?;
        let mac = self
            .radio
            .prepare_ap(&link.shared, reservation)
            .map_err(mac_error)?;
        Ok(DataPublication {
            binding: link.binding,
            peer: link.shared.peer.lifetime(),
            grant,
            mac,
        })
    }

    /// Atomically revalidate original grants, association and security at
    /// the physical doorbell. The resolver returns actual live owners.
    ///
    /// # Errors
    /// Any changed RF/inventory/MAC authority or duplicate publication.
    pub fn arm_batch<'b, C: Borrow<Grant> + 'b, T: 'b, K: KeyAuthority + 'b, A, L, Item>(
        &mut self,
        items: &[Item],
        publication_of: impl Fn(&Item) -> &DataPublication,
        mut resolve: impl FnMut(Route<ApSource>) -> Result<DataLink<'b, K, C, T, A, L>>,
    ) -> Result<()>
    where
        A: Storage<Option<NonZeroU64>> + 'b,
        L: Storage<Option<ApLink<C, T>>> + 'b,
    {
        let mut failure = None;
        self.radio
            .arm_ap_batch(
                items,
                |item| publication_of(item).mac,
                |item| {
                    let p = publication_of(item);
                    let checked = (|| {
                        let link = resolve(p.route())?;
                        let grant =
                            qualify(self.registry, self.rf, &link, p.route(), self.clock.0)?;
                        if link.binding != p.binding
                            || link.shared.peer.lifetime() != p.peer
                            || grant != p.grant
                        {
                            return Err(Error::STALE);
                        }
                        Ok(link.shared)
                    })();
                    checked.map_err(|error| {
                        failure = Some(error);
                        mac::Error::Stale
                    })
                },
            )
            .map_err(|error| failure.unwrap_or_else(|| mac_error(error)))
    }
}

fn qualify<C: Borrow<Grant>, T, K: KeyAuthority, I: ProfileSource, R: PolicyProvider>(
    registry: &Registry<'_, I>,
    rf: &mut rf::Owner<'_, R>,
    link: &DataLink<
        '_,
        K,
        C,
        T,
        impl Storage<Option<NonZeroU64>>,
        impl Storage<Option<ApLink<C, T>>>,
    >,
    route: Route<ApSource>,
    now_ms: u64,
) -> Result<Grant> {
    let source = route.source();
    if link.binding.native() != source.link
        || link.shared.identity != source.link
        || link.shared.peer.association() != source.association
        || link.shared.peer.owner() != route.owner()
    {
        return Err(Error::STALE);
    }
    let native = link.shared.ap.link(source.link).map_err(|_| Error::STALE)?;
    link.binding.validate(registry, rf, native, now_ms).copied()
}
