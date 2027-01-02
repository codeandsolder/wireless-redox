// SPDX-License-Identifier: GPL-2.0-only
//! Incarnation-qualified reversible admission closure across all peer queues.

use super::{Error, OwnerId, OwnerSlot, PacketSlot, QueueSlot, Scheduler, TxDisposition};
use core::{num::NonZeroU64, ops::DerefMut};

// Not a public StopReason: arbitrary queue/AC wakeups must not release
// a peer-wide transaction.
pub(super) const PAUSED: u8 = 128;

/// Exact pause transaction of an original scheduler owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "retain through definitive resume or owner retirement"]
pub struct PeerPause {
    owner: OwnerId,
    serial: NonZeroU64,
}

impl PeerPause {
    /// Original paused owner, across all of its link and traffic queues.
    #[must_use = "match the original peer"]
    pub const fn owner(self) -> OwnerId {
        self.owner
    }
}

impl<P, O, Q, S> Scheduler<P, O, Q, S>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<P>]>,
{
    /// Close all admission for this owner without changing its lifetime,
    /// sequence counters, BA agreements or independent stop reasons.
    /// Queued packets and reserved/published owners remain intact. New
    /// queue/BA registration and new BA negotiation cannot bypass the pause.
    /// # Errors
    /// Stale, already paused/closing, or transaction identity exhausted.
    pub fn pause_owner(&mut self, owner: OwnerId) -> Result<PeerPause, Error> {
        let index = self.owner_index(owner)?;
        if self.owners[index].closing || self.owners[index].pause.is_some() {
            return Err(Error::Busy);
        }
        let serial = self.identity(index)?.serial;
        self.owners[index].pause = Some(serial);
        for queue in 0..self.queues.len() {
            if self.queues[queue].key.is_some_and(|key| key.owner == owner)
                && let Some(ac) = self.queues[queue].ac
            {
                self.detach(queue, ac);
            }
        }
        Ok(PeerPause { owner, serial })
    }

    fn pause_index(&self, pause: PeerPause) -> Result<usize, Error> {
        let index = self.owner_index(pause.owner)?;
        if self.owners[index].pause != Some(pause.serial) {
            return Err(Error::Stale);
        }
        if self.owners[index].closing {
            return Err(Error::Stopped);
        }
        Ok(index)
    }

    /// Check actual selected, queued, reserved, armed, sequence and BA
    /// owners under scheduler serialization. A zero airtime estimate is
    /// not a terminal packet receipt. Stable BA agreements may survive;
    /// in-progress negotiation or pending DELBA must finish first.
    /// This does not certify external RX/firmware/crypto producer drains.
    /// # Errors
    /// Stale pause or permanently closing owner.
    pub fn pause_drained(&self, pause: PeerPause) -> Result<bool, Error> {
        self.check_pause(pause, true)
    }

    /// Check that only unreserved FIFO entries remain with the owner stopped.
    /// A caller retaining these entries must revalidate their admission on
    /// resume. This is insufficient for releasing or retiring the owner.
    /// # Errors
    /// Stale pause or permanently closing owner.
    pub fn pause_quiescent(&self, pause: PeerPause) -> Result<bool, Error> {
        self.check_pause(pause, false)
    }

    fn check_pause(&self, pause: PeerPause, require_empty: bool) -> Result<bool, Error> {
        let owner = &self.owners[self.pause_index(pause)?];
        Ok(owner.sequences.iter().all(|sequence| sequence.drained())
            && owner.ba.iter().flatten().all(|ba| {
                ba.delba.is_none() && ba.session.disposition(false) != TxDisposition::Held
            })
            && self.queues.iter().all(|queue| {
                queue.key.is_none_or(|key| key.owner != pause.owner)
                    || (!queue.selected
                        && (!require_empty || queue.queued == 0)
                        && queue.outstanding == 0)
            }))
    }

    /// Release only the original transaction after a definite cancellation
    /// or after the operation has actually become safe for new packets.
    /// Retained FIFO packets are eligible again subject to other stops.
    /// # Errors
    /// Stale pause or permanently closing owner.
    pub fn resume_owner(&mut self, pause: PeerPause, now: u64) -> Result<(), Error> {
        let index = self.pause_index(pause)?;
        self.owners[index].pause = None;
        for queue in 0..self.queues.len() {
            if self.queues[queue]
                .key
                .is_some_and(|key| key.owner == pause.owner)
            {
                self.schedule(queue, now)?;
            }
        }
        Ok(())
    }
}
