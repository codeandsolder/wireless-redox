// SPDX-License-Identifier: GPL-2.0-only
//! Concrete single-link station data attachment, sharing the AP producer.
//!
//! The original station MLME, physical BSS peer and RF grant stay with
//! control. Pairwise and remote GTK replay tables are retained here and
//! borrowed by the actual WMI/REO/RX producers, never reinstalled elsewhere.

use super::{
    super::{
        data_peer, data_vdev, genl::RequestBuffer, host_skb::HostSkb, netdev::TxStats,
        wireless_core,
    },
    RawSequence, StationLink, mac, status, unicast,
};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::peer::Single;
use wireless_cfg80211::{
    dispatch::{self, Result as DResult},
    inventory::{LinkNumber, ProfileSource, Registry, capability::Role},
    regulatory::{self as rf, PolicyProvider},
    runtime::{
        connection::Connection,
        station::{LinkBinding, TxLink, mac_error},
    },
};
use wireless_mac80211::{
    mlme::{RxLink, Station},
    runtime::tx::{SequenceSource, queues::LinkQueues},
    rx_security::{KeyTables, Keys, Scope},
};

type Peer<M> = mac::Peer<unicast::Pairwise<M>>;
type Queues = unicast::Queues<RxLink>;

/// Returned actual key allocations after the shared packet owner has
/// retired. The control frontend performs the original hardware key drain
/// before destroying these tables.
pub(crate) struct Retired<M> {
    pub(crate) pairwise: KBox<Keys<M>>,
    pub(crate) group: KBox<Keys<M>>,
}

#[must_use = "retain through original peer, key, queue and terminal retirement"]
pub(crate) struct Owner<M> {
    owners: unicast::Owners<Peer<M>, RxLink>,
    group: Option<KBox<Keys<M>>>,
    physical: Single,
    vdev: data_vdev::Binding,
    binding: Option<LinkBinding>,
    closed: bool,
}

impl<M> Owner<M> {
    /// Allocate the one original key table per receive domain and register
    /// the actual MLME peer. All fallible allocation precedes registration.
    #[inline(never)]
    pub(crate) fn register(
        radio: &mut wireless_core::Radio<HostSkb>,
        station: &Station,
        connection: &Connection<RequestBuffer>,
        sequences: [SequenceSource; 16],
        vdev: data_vdev::Binding,
        physical: &data_peer::Owner,
        stats: Arc<TxStats>,
    ) -> DResult<KBox<Self>> {
        let binding = connection.binding();
        let accepted = connection
            .association()
            .ok_or(dispatch::Error::NOT_CONNECTED)?;
        let request = station
            .request(binding.id())
            .ok_or(dispatch::Error::STALE)?;
        let link = request.target.link(0).ok_or(dispatch::Error::STALE)?;
        let physical = physical
            .tx_identity(vdev)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        if station.current() != Some(binding.id())
            || request.target.mld()
            || vdev.role() != Role::Station
            || vdev.link().number() != LinkNumber::Legacy
            || vdev.link().lifetime() != link.lifetime
            || vdev.activation() != binding.activation()
            || accepted.target().id() != vdev.activation().interface()
            || vdev.address() != link.local.bytes()
            || physical.station().generation() != request.peer_lifetime
        {
            return Err(dispatch::Error::STALE);
        }
        let slot = KBox::new_uninit(GFP_KERNEL)
            .map_err(|error| dispatch::Error::platform(Error::from(error).to_errno()))?;
        let keys = unicast::pairwise(request.peer_lifetime)?;
        let group = unicast::allocate_keys(
            Scope::Group {
                peer: physical.station().generation(),
                link: physical.link().generation(),
            },
            true,
        )?;
        let peer = radio
            .register_authority(
                station,
                binding.id(),
                accepted.port_policy(),
                keys,
                sequences,
            )
            .map_err(mac_error)?;
        Ok(slot.write(Self {
            owners: unicast::Owners::new(peer, stats),
            group: Some(group),
            physical,
            vdev,
            binding: None,
            closed: false,
        }))
    }

    pub(crate) fn peer(&self) -> DResult<&Peer<M>> {
        self.owners.peer()
    }

    /// Borrow the sole original data keys for the native programming and
    /// replay operations; the remote GTK is always receive-only.
    pub(crate) fn key_tables(&mut self) -> DResult<KeyTables<'_, M>> {
        let peer = self.owners.peer.as_mut().ok_or(dispatch::Error::STALE)?;
        let group = self.group.as_deref_mut().ok_or(dispatch::Error::STALE)?;
        Ok(KeyTables {
            pairwise: Some(&mut **peer.keys_mut()),
            group: Some(group),
        })
    }

    pub(crate) fn select_key(&mut self, index: Option<u8>) -> DResult<()> {
        self.owners
            .peer
            .as_mut()
            .ok_or(dispatch::Error::STALE)?
            .select_key(index)
            .map_err(mac_error)
    }

    /// Populate exact queues, retaining partial allocation on backpressure.
    #[inline(never)]
    pub(crate) fn populate(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        station: &Station,
        qos: bool,
    ) -> DResult<()> {
        if self.closed {
            return Err(dispatch::Error::STALE);
        }
        let peer = self.owners.peer.as_ref().ok_or(dispatch::Error::STALE)?;
        let queues = unicast::queues(&mut self.owners.queues, qos, |storage| {
            LinkQueues::new(peer, station, 0, qos, storage)
        })?;
        queues.populate(radio, peer, station).map_err(mac_error)
    }

    /// Retain the actual qualified RF and inventory binding. A failed
    /// renewal leaves the original binding available for ordered drain,
    /// not permission to transmit under an invalid grant.
    #[inline(never)]
    pub(crate) fn bind<I: ProfileSource, R: PolicyProvider>(
        &mut self,
        registry: &Registry<'_, I>,
        rf: &mut rf::Owner<'_, R>,
        station: &Station,
        grant: rf::Ticket,
        now_ms: u64,
    ) -> DResult<()> {
        if self.closed {
            return Err(dispatch::Error::STALE);
        }
        let route = self.queues()?.binding_route().map_err(mac_error)?;
        self.binding = Some(LinkBinding::new(
            registry,
            rf,
            station,
            route,
            (self.vdev.activation(), self.vdev.link()),
            grant,
            now_ms,
        )?);
        Ok(())
    }

    pub(crate) fn queues(&self) -> DResult<&Queues> {
        self.owners.queues()
    }

    pub(crate) fn contains(&self, route: mac::Route) -> bool {
        !self.closed && self.binding.is_some() && self.owners.contains(route)
    }

    /// The actual original station, key table, physical peer and RF binding.
    /// Every enqueue and doorbell still checks the current shared authority.
    pub(crate) fn link<'a>(
        &'a self,
        station: &'a Station,
        physical: &'a data_peer::Owner,
        raw_sequence: Option<RawSequence>,
    ) -> DResult<StationLink<'a, unicast::Pairwise<M>>> {
        let peer = self.peer()?;
        let queues = self.queues()?;
        let binding = self.binding.ok_or(dispatch::Error::STALE)?;
        if self.closed
            || station.current() != Some(peer.connection())
            || queues.source().connection != peer.connection()
            || physical
                .tx_identity(self.vdev)
                .map_err(|error| dispatch::Error::platform(error.to_errno()))?
                != self.physical
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(StationLink {
            shared: TxLink {
                binding,
                peer,
                station,
            },
            vdev: self.vdev,
            peer: physical,
            raw_sequence,
        })
    }

    /// Terminal accounting remains valid even when current MLME has closed.
    pub(crate) fn stats(&self, route: mac::Route<mac::Source>) -> Option<&TxStats> {
        self.owners
            .stats(self.owners.peer.as_ref()?.owner(), route.station().ok()?)
    }

    /// Seal original admission before physical and status joins.
    pub(crate) fn close(&mut self, radio: &mut wireless_core::Radio<HostSkb>) -> DResult<()> {
        self.closed = true;
        self.binding = None;
        if let Some(peer) = self.owners.peer.as_ref() {
            radio.close(peer).map_err(mac_error)?;
        }
        if let Some(queues) = self.owners.queues.as_mut() {
            queues.close(radio).map_err(mac_error)?;
        }
        Ok(())
    }

    /// Transfer the exact software packet to the common terminal path.
    pub(crate) fn drain(
        &self,
        radio: &mut wireless_core::Radio<HostSkb>,
    ) -> DResult<Option<mac::Packet<HostSkb>>> {
        let Some(queues) = self.owners.queues.as_ref() else {
            return Ok(None);
        };
        queues.drain(radio, self.peer()?).map_err(mac_error)
    }

    /// Retain the original key/queue ownership if any receipt is outstanding.
    /// All deferred RX, physical TX and notification workers must be joined
    /// before the caller retires the original key tables.
    pub(crate) fn retire(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        statuses: &status::Queue,
    ) -> DResult<Retired<M>> {
        let peer = self.owners.peer.as_ref().ok_or(dispatch::Error::STALE)?;
        if !self.closed || statuses.owns_peer(peer.owner()) || self.group.is_none() {
            return Err(dispatch::Error::BUSY);
        }
        if let Some(queues) = self.owners.queues.as_mut() {
            queues.retire(radio, peer).map_err(mac_error)?;
        }
        let keys = radio.retire(&mut self.owners.peer).map_err(mac_error)?;
        self.owners.queues = None;
        let group = self.group.take().ok_or(dispatch::Error::STALE)?;
        Ok(Retired {
            pairwise: keys.into_storage(),
            group,
        })
    }
}
