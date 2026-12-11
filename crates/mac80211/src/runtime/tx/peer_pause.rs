// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed evidence from the original scheduler and peer key owner.

use super::{Error, Packet, Peer, PortPolicy, Radio, key::KeyAuthority};
use crate::{
    link_reconfiguration::Mld,
    mlme::{self, ConnectionId, topology::Address},
    tx_scheduler::{OwnerSlot, PacketSlot, PeerPause, QueueSlot},
};
use core::{marker::PhantomData, num::NonZeroU64, ops::DerefMut};

/// Borrow of a drained, paused peer and its available key view.
///
/// The original scheduler, peer and live MLME connection remain borrowed
/// through the consumer's publication. This does not replace the hardware
/// key/PN or RX fences.
#[derive(Debug)]
#[must_use = "keep the original scheduler and peer borrowed through publication"]
pub struct DrainedPeer<'a> {
    peer: NonZeroU64,
    connection: ConnectionId,
    local: Address,
    remote: Address,
    mld: bool,
    _borrow: PhantomData<&'a ()>,
}

impl DrainedPeer<'_> {
    /// Original shared peer association incarnation.
    #[must_use = "join the original shared peer"]
    pub const fn lifetime(&self) -> NonZeroU64 {
        self.peer
    }

    /// Check the logical original association (interface, peer incarnation
    /// and both MLD addresses). Physical boot and link identity remain the
    /// responsibility of the original driver cohort.
    #[must_use = "reject a drain witness for another association"]
    pub fn matches_mld(&self, mld: Mld) -> bool {
        self.mld
            && self.connection.interface() == mld.interface
            && self.peer == mld.peer
            && self.local == mld.local
            && self.remote == mld.remote
    }
}

impl<P, O, Q, S> Radio<P, O, Q, S>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<Packet<P>>]>,
{
    /// Begin an exact reversible pause of the original shared peer.
    /// # Errors
    /// Stale, permanently closing, or already paused.
    pub fn pause_peer<K: KeyAuthority>(&mut self, peer: &Peer<K>) -> Result<PeerPause, Error> {
        self.scheduler.pause_owner(peer.owner()).map_err(Into::into)
    }

    /// Qualify actual software ownership and stable key availability
    /// while holding the original scheduler, peer and connected MLME
    /// immutably borrowed.
    /// # Errors
    /// Foreign pause or association, incomplete packet/BA drainage, or
    /// unavailable key view.
    pub fn drained_peer<'a, K: KeyAuthority>(
        &'a self,
        peer: &'a Peer<K>,
        station: &'a mlme::Station,
        pause: PeerPause,
    ) -> Result<DrainedPeer<'a>, Error> {
        if pause.owner() != peer.owner() || station.association(peer.connection()).is_none() {
            return Err(Error::Stale);
        }
        let request = station.request(peer.connection()).ok_or(Error::Stale)?;
        if request.peer_lifetime != peer.lifetime() {
            return Err(Error::Stale);
        }
        if !self.scheduler.pause_drained(pause)? {
            return Err(crate::tx_scheduler::Error::Busy.into());
        }
        if !peer.keys().available() || peer.keys().receive_only() {
            return Err(Error::Protection);
        }
        PortPolicy::validate_selection(peer.keys(), peer.security.selected_key)?;
        Ok(DrainedPeer {
            peer: peer.lifetime(),
            connection: peer.connection(),
            local: request.target.local(),
            remote: request.target.peer(),
            mld: request.target.mld(),
            _borrow: PhantomData,
        })
    }

    /// Resume the original transaction without clearing other stop reasons.
    /// # Errors
    /// Stale, foreign, or permanently closing peer.
    pub fn resume_peer<K: KeyAuthority>(
        &mut self,
        peer: &Peer<K>,
        pause: PeerPause,
        now: u64,
    ) -> Result<(), Error> {
        if pause.owner() != peer.owner() {
            return Err(Error::Stale);
        }
        self.scheduler.resume_owner(pause, now).map_err(Into::into)
    }
}
