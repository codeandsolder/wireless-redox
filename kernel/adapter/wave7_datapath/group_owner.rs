// SPDX-License-Identifier: GPL-2.0-only
//! Retained scheduler attachment for an acknowledged AP start.
//!
//! The control frontend owns the existing AP self peer and GTK table.
//! This attachment retains no key material or duplicate buffering state.

use super::{
    super::{
        data_peer, data_vdev, host_skb::HostSkb, netdev::TxStats, wave7_control::keys::GroupData,
        wireless_core,
    },
    GroupLink, mac,
};
use core::borrow::Borrow;
use kernel::sync::Arc;
use wireless_cfg80211::{
    dispatch::{self, Result as DResult},
    regulatory::Grant,
    runtime::{ap::Binding, station::mac_error},
};
use wireless_mac80211::{ap::lifecycle::ApLink, tx_scheduler::PeerPause};

/// One running BSS's group queue and exact netdev accounting.
#[must_use = "retain through group queue and physical terminal joins"]
pub(crate) struct Owner {
    group: mac::group::Group,
    stats: Arc<TxStats>,
}

impl Owner {
    /// Register only the actual AP self peer against the acknowledged
    /// start. No queue allocation failure can lose the scheduler owner.
    pub(crate) fn register<C, T>(
        radio: &mut wireless_core::Radio<HostSkb>,
        ap: &ApLink<C, T>,
        binding: Binding,
        vdev: data_vdev::Binding,
        physical: &data_peer::Owner,
        policy: mac::PortPolicy,
        stats: Arc<TxStats>,
    ) -> DResult<Self> {
        let peer = physical
            .group_tx_identity(vdev)
            .map_err(|error| dispatch::Error::platform(error.to_errno()))?;
        if binding.native() != ap.identity()
            || binding.inventory() != vdev.link()
            || binding.activation() != vdev.activation()
            || ap.identity().link().get().is_some()
        {
            return Err(dispatch::Error::STALE);
        }
        let source = mac::GroupSource {
            link: ap.identity(),
            peer: peer.station().generation(),
            key_link: peer.link().generation(),
        };
        let group = radio
            .register_group(ap, source, policy.ethertype, policy.protected_data)
            .map_err(mac_error)?;
        Ok(Self { group, stats })
    }

    /// Retry after capacity is returned, retaining the original owner.
    pub(crate) fn populate(&mut self, radio: &mut wireless_core::Radio<HostSkb>) -> DResult<()> {
        radio.populate_group(&mut self.group).map_err(mac_error)
    }

    pub(crate) fn contains(&self, route: mac::Route<mac::GroupSource>) -> bool {
        self.group.route() == Some(route)
    }

    /// Borrow the actual local GTK table, including an empty table on an
    /// open BSS. The control frontend refuses projection while a key
    /// request is pending, and retains the original table during DMA.
    pub(crate) fn link<'a, C: Borrow<Grant>, T>(
        &'a self,
        ap: &'a ApLink<C, T>,
        binding: Binding,
        vdev: data_vdev::Binding,
        physical: &'a data_peer::Owner,
        data: GroupData<'a>,
    ) -> DResult<GroupLink<'a, C, T>> {
        let route = self.group.route().ok_or(dispatch::Error::BUSY)?;
        let link = GroupLink {
            shared: mac::group::Link {
                group: &self.group,
                ap,
                keys: data.keys,
                selected: data.selected,
            },
            binding,
            vdev,
            peer: physical,
            programmed: data.programmed,
        };
        link.identity(route).map_err(super::Failure::dispatch)?;
        Ok(link)
    }

    /// Keep terminal accounting valid even after admission closes.
    pub(crate) fn stats(&self, route: mac::Route<mac::Source>) -> Option<&TxStats> {
        route
            .group()
            .ok()
            .filter(|route| self.contains(*route))
            .map(|_| &*self.stats)
    }

    pub(crate) fn pause(&self, radio: &mut wireless_core::Radio<HostSkb>) -> DResult<PeerPause> {
        radio.pause_group(&self.group).map_err(mac_error)
    }

    pub(crate) fn paused_drained(
        &self,
        radio: &wireless_core::Radio<HostSkb>,
        pause: PeerPause,
    ) -> DResult<bool> {
        radio
            .group_pause_drained(&self.group, pause)
            .map_err(mac_error)
    }

    pub(crate) fn paused_quiescent(
        &self,
        radio: &wireless_core::Radio<HostSkb>,
        pause: PeerPause,
    ) -> DResult<bool> {
        radio
            .group_pause_quiescent(&self.group, pause)
            .map_err(mac_error)
    }

    pub(crate) fn resume(
        &self,
        radio: &mut wireless_core::Radio<HostSkb>,
        pause: PeerPause,
        now: u64,
    ) -> DResult<()> {
        radio
            .resume_group(&self.group, pause, now)
            .map_err(mac_error)
    }

    pub(crate) fn close(&mut self, radio: &mut wireless_core::Radio<HostSkb>) -> DResult<()> {
        radio.close_group(&mut self.group).map_err(mac_error)
    }

    /// Return the original packet for ordinary never-visible terminal
    /// processing. No queue or device ownership is reconstructed.
    pub(crate) fn drain(
        &self,
        radio: &mut wireless_core::Radio<HostSkb>,
    ) -> DResult<Option<mac::Packet<HostSkb>>> {
        radio.drain_group(&self.group).map_err(mac_error)
    }

    /// Only call after the producer and terminal worker joins. The shared
    /// scheduler independently rejects outstanding reservations/credits.
    /// Keep the attachment slot on failure, so recovery can retry it.
    pub(crate) fn retire(
        slot: &mut Option<Self>,
        radio: &mut wireless_core::Radio<HostSkb>,
    ) -> DResult<()> {
        let owner = slot.as_mut().ok_or(dispatch::Error::STALE)?;
        radio.retire_group(&mut owner.group).map_err(mac_error)?;
        *slot = None;
        Ok(())
    }
}
