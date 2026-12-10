// SPDX-License-Identifier: GPL-2.0-only
//! Borrowed evidence from the original scheduler and peer key owner.

use super::{Error, Packet, Peer, Radio, key::KeyAuthority};
use crate::tx_scheduler::{OwnerSlot, PacketSlot, PeerPause, QueueSlot};
use core::{marker::PhantomData, num::NonZeroU64, ops::DerefMut};

/// Borrow of a drained, paused peer and its available key view. The
/// original scheduler and peer remain borrowed through the consumer's
/// publication. This does not replace the hardware key/PN or RX fences.
#[derive(Debug)]
#[must_use = "keep the original scheduler and peer borrowed through publication"]
pub struct DrainedPeer<'a> {
    lifetime: NonZeroU64,
    _borrow: PhantomData<&'a ()>,
}

impl DrainedPeer<'_> {
    /// Original shared peer association incarnation.
    #[must_use = "join the original shared peer"]
    pub const fn lifetime(&self) -> NonZeroU64 {
        self.lifetime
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
    /// while holding both original shared owners immutably borrowed.
    /// # Errors
    /// Foreign pause, incomplete packet/BA drainage, or unavailable key view.
    pub fn drained_peer<'a, K: KeyAuthority>(
        &'a self,
        peer: &'a Peer<K>,
        pause: PeerPause,
    ) -> Result<DrainedPeer<'a>, Error> {
        if pause.owner() != peer.owner() {
            return Err(Error::Stale);
        }
        if !self.scheduler.pause_drained(pause)? {
            return Err(crate::tx_scheduler::Error::Busy.into());
        }
        if !peer.keys().available() {
            return Err(Error::Protection);
        }
        let _key = peer.key()?;
        Ok(DrainedPeer {
            lifetime: peer.lifetime(),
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
