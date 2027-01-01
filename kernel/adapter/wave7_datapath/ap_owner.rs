// SPDX-License-Identifier: GPL-2.0-only
//! Concrete per-association data ownership for the original AP frontend.
//!
//! The AP's station/Port and physical peer stay with control. This object
//! owns only the scheduler receipts, sole pairwise key table, and original
//! netdev lifetime counters. Keep it through every terminal/status join.

use super::{
    super::{data_peer, data_vdev, host_skb::HostSkb, netdev::TxStats, wireless_core},
    ApLink, mac, status, unicast,
};
use core::borrow::Borrow;
use kernel::{prelude::*, sync::Arc};
use wireless_cfg80211::{
    dispatch::{self, Result as DResult},
    regulatory::Grant,
    runtime::{ap::Binding, station::mac_error},
};
use wireless_mac80211::{
    ap::{lifecycle::LinkIdentity, port::Port, power_save::Station},
    runtime::tx::queues::LinkQueues,
    rx_security::Keys,
    tx_scheduler::PeerPause,
};

pub(crate) use super::unicast::Pairwise;
type Peer<M> = mac::ap::Peer<Pairwise<M>>;
type Queues = unicast::Queues<mac::ApSource>;

/// One original AP association's TX/key owner. Not an interface or a
/// second peer database. A disassociation may retain the physical peer
/// but must retire this owner before registering the new association.
#[must_use = "retain through the original queue, key and terminal drains"]
pub(crate) struct Owner<M> {
    owners: unicast::Owners<Peer<M>, mac::ApSource>,
}

impl<M> Owner<M> {
    /// Allocate the initial, empty pairwise table before any native key
    /// request; the caller subsequently borrows it for WMI/RX/management.
    /// No fallible allocation follows the shared scheduler registration.
    #[inline(never)]
    pub(crate) fn register<C, T>(
        radio: &mut wireless_core::Radio<HostSkb>,
        ap: &wireless_core::Ap<C, T>,
        spec: mac::ap::Spec,
        stats: Arc<TxStats>,
    ) -> DResult<KBox<Self>> {
        let slot = KBox::new_uninit(GFP_KERNEL)
            .map_err(|error| dispatch::Error::platform(Error::from(error).to_errno()))?;
        let keys = unicast::pairwise(spec.lifetime)?;
        let peer = radio.register_ap(ap, spec, keys).map_err(mac_error)?;
        Ok(slot.write(Self {
            owners: unicast::Owners::new(peer, stats),
        }))
    }

    pub(crate) fn peer(&self) -> DResult<&Peer<M>> {
        self.owners.peer()
    }

    /// The original key table, including its material and replay authority.
    /// Do not lease or mutate it independently of the real control gate.
    pub(crate) fn keys_mut(&mut self) -> DResult<&mut Keys<M>> {
        Ok(&mut **self
            .owners
            .peer
            .as_mut()
            .ok_or(dispatch::Error::STALE)?
            .keys_mut())
    }

    pub(crate) fn select_key(&mut self, index: Option<u8>) -> DResult<()> {
        self.owners
            .peer
            .as_mut()
            .ok_or(dispatch::Error::STALE)?
            .select_key(index)
            .map_err(mac_error)
    }

    /// Populate exact queue receipts against the existing AP lifecycle.
    /// A partial allocation remains with this original owner on failure.
    #[inline(never)]
    pub(crate) fn populate<C, T>(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        ap: &wireless_core::Ap<C, T>,
        station: &Station,
        port: &Port,
        identity: LinkIdentity,
        qos: bool,
    ) -> DResult<()> {
        let peer = self.owners.peer.as_ref().ok_or(dispatch::Error::STALE)?;
        let link = mac::ap::Link {
            ap,
            peer,
            port,
            power_save: station,
            identity,
        };
        let queues = unicast::queues(&mut self.owners.queues, qos, |storage| {
            LinkQueues::new_ap(&link, qos, storage)
        })?;
        queues.populate_ap(radio, &link).map_err(mac_error)
    }

    pub(crate) fn queues(&self) -> DResult<&Queues> {
        self.owners.queues()
    }

    /// Resolve the original queue, never a firmware peer number. The
    /// frontend separately obtains the original live Port from ApPeer.
    pub(crate) fn contains(&self, route: mac::Route<mac::ApSource>) -> bool {
        self.owners.contains(route)
    }

    pub(crate) fn retains(&self, route: mac::Route<mac::ApSource>) -> bool {
        self.owners.retains(route)
    }

    /// Project the original owners into the common physical producer.
    pub(crate) fn link<'a, C: Borrow<Grant>, T>(
        &'a self,
        ap: &'a wireless_core::Ap<C, T>,
        station: &'a Station,
        port: &'a Port,
        binding: Binding,
        vdev: data_vdev::Binding,
        physical: &'a data_peer::Owner,
    ) -> DResult<ApLink<'a, Pairwise<M>, C, T>> {
        let peer = self.peer()?;
        let queues = self.queues()?;
        let identity = binding.native();
        if queues.source().association != peer.association()
            || queues.source().link != identity
            || station.association() != peer.association()
            || physical.identity().station().generation() != peer.lifetime()
        {
            return Err(dispatch::Error::STALE);
        }
        Ok(ApLink {
            shared: mac::ap::Link {
                ap,
                peer,
                port,
                power_save: station,
                identity,
            },
            binding,
            vdev,
            peer: physical,
        })
    }

    /// Terminal accounting remains valid after admission/queues close.
    /// The MAC already checked the exact publication before yielding
    /// the noncopyable terminal; no current port permission is required.
    pub(crate) fn stats(&self, route: mac::Route<mac::Source>) -> Option<&TxStats> {
        let route = route.ap().ok()?;
        self.owners.stats(self.owners.peer.as_ref()?.owner(), route)
    }

    /// Seal original scheduler admission. Control closes the sole Port
    /// before this call, and independently joins the physical peer.
    pub(crate) fn close(&mut self, radio: &mut wireless_core::Radio<HostSkb>) -> DResult<()> {
        if let Some(peer) = self.owners.peer.as_mut() {
            radio.close_ap(peer).map_err(mac_error)?;
        }
        if let Some(queues) = self.owners.queues.as_mut() {
            queues.close(radio).map_err(mac_error)?;
        }
        Ok(())
    }

    /// Drain a reversible key transition without retiring the association.
    pub(crate) fn drain_paused(
        &self,
        radio: &mut wireless_core::Radio<HostSkb>,
        pause: PeerPause,
    ) -> DResult<Option<mac::Packet<HostSkb>>> {
        self.queues()?
            .drain_paused_ap(radio, self.peer()?, pause)
            .map_err(mac_error)
    }

    /// Return one original software packet for the terminal/status join.
    /// The caller retains the returned owner until joined, outside IRQ
    /// context. Physical owners remain with their actual cookie pool.
    pub(crate) fn drain(
        &self,
        radio: &mut wireless_core::Radio<HostSkb>,
    ) -> DResult<Option<mac::Packet<HostSkb>>> {
        let Some(queues) = self.owners.queues.as_ref() else {
            return Ok(None);
        };
        queues.drain_ap(radio, self.peer()?).map_err(mac_error)
    }

    /// Retire the shared scheduler owner only after its original queues,
    /// physical credits, and notifications have joined. Caller also
    /// joins any retained terminal-sink failure before retiring this
    /// projection; the key table is returned for ordered physical retire.
    pub(crate) fn retire(
        &mut self,
        radio: &mut wireless_core::Radio<HostSkb>,
        statuses: &status::Queue,
    ) -> DResult<KBox<Keys<M>>> {
        let peer = self.owners.peer.as_ref().ok_or(dispatch::Error::STALE)?;
        if statuses.owns_peer(peer.owner()) {
            return Err(dispatch::Error::BUSY);
        }
        if let Some(queues) = self.owners.queues.as_mut() {
            queues.retire_ap(radio, peer).map_err(mac_error)?;
        }
        let keys = radio.retire_ap(&mut self.owners.peer).map_err(mac_error)?;
        self.owners.queues = None;
        Ok(keys.into_storage())
    }
}
