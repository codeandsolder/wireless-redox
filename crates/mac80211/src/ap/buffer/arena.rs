// SPDX-License-Identifier: GPL-2.0-only
//! Intrusive FIFO and private reservation storage.

use super::{
    Error, Index, List, NonZeroU64, OwnerId, OwnerSlot, PacketSlot, Pool, QueueId, Rejected,
    Removed, Reservation, Reserved, State,
};

#[derive(Clone, Copy)]
enum Chain {
    Queued,
    Held,
}

impl<P, O, S> Pool<P, O, S>
where
    O: AsRef<[OwnerSlot]> + AsMut<[OwnerSlot]>,
    S: AsRef<[PacketSlot<P>]> + AsMut<[PacketSlot<P>]>,
{
    fn chain(&self, key: Index, chain: Chain) -> List {
        let q = self.queue(key);
        match chain {
            Chain::Queued => q.queued,
            Chain::Held => q.held,
        }
    }

    fn set_chain(&mut self, key: Index, chain: Chain, list: List) {
        let q = self.queue_mut(key);
        match chain {
            Chain::Queued => q.queued = list,
            Chain::Held => q.held = list,
        }
    }

    fn unlink(&mut self, key: Index, chain: Chain, index: usize) {
        let mut list = self.chain(key, chain);
        let slots = self.packets.as_mut();
        let prev = slots[index].prev.take();
        let next = slots[index].next.take();
        if let Some(prev) = prev {
            slots[prev].next = next;
        } else {
            list.first = next;
        }
        if let Some(next) = next {
            slots[next].prev = prev;
        } else {
            list.last = prev;
        }
        list.count -= 1;
        self.set_chain(key, chain, list);
    }

    fn insert_after(&mut self, key: Index, chain: Chain, index: usize, prev: Option<usize>) {
        let mut list = self.chain(key, chain);
        let slots = self.packets.as_mut();
        let next = prev.map_or(list.first, |p| slots[p].next);
        slots[index].prev = prev;
        slots[index].next = next;
        if let Some(prev) = prev {
            slots[prev].next = Some(index);
        } else {
            list.first = Some(index);
        }
        if let Some(next) = next {
            slots[next].prev = Some(index);
        } else {
            list.last = Some(index);
        }
        list.count += 1;
        self.set_chain(key, chain, list);
    }

    fn append(&mut self, key: Index, chain: Chain, index: usize) {
        let prev = self.chain(key, chain).last;
        self.insert_after(key, chain, index, prev);
    }

    fn release(&mut self, index: usize, id: QueueId) {
        let slot = &mut self.packets.as_mut()[index];
        slot.state = State::Free;
        slot.next = self.free;
        slot.prev = None;
        self.free = Some(index);
        if id.class().filtered() {
            self.filtered -= 1;
        } else {
            self.normal -= 1;
        }
    }

    pub(super) fn insert_packet(
        &mut self,
        key: Index,
        id: QueueId,
        order: NonZeroU64,
        queued_at: u64,
        packet: P,
    ) -> Result<(), Rejected<P>> {
        let Some(index) = self.free else {
            return Err(Rejected {
                reason: Error::Buffer,
                packet,
            });
        };
        let slot = &mut self.packets.as_mut()[index];
        self.free = slot.next.take();
        slot.state = State::Queued(packet);
        slot.order = order.get();
        slot.queued_at = queued_at;
        self.append(key, Chain::Queued, index);
        if id.class().filtered() {
            self.filtered += 1;
        } else {
            self.normal += 1;
        }
        Ok(())
    }

    fn take_head(&mut self, key: Index) -> Result<Option<(usize, P)>, Error> {
        let Some(index) = self.queue(key).queued.first else {
            return Ok(None);
        };
        let slot = &mut self.packets.as_mut()[index];
        let state = core::mem::replace(&mut slot.state, State::Free);
        let State::Queued(packet) = state else {
            slot.state = state;
            return Err(Error::State);
        };
        self.unlink(key, Chain::Queued, index);
        Ok(Some((index, packet)))
    }

    pub(super) fn remove_head(&mut self, key: Index) -> Result<Option<Removed<P>>, Error> {
        let id = self.queue_id(key)?;
        let Some((index, packet)) = self.take_head(key)? else {
            return Ok(None);
        };
        let queued_at = self.packets.as_ref()[index].queued_at;
        self.release(index, id);
        Ok(Some(Removed {
            queue: id,
            packet,
            queued_at,
        }))
    }

    /// Transfer the oldest queued packet out of buffering on wake or teardown.
    /// The caller must serialize this with all private service reservations.
    ///
    /// # Errors
    /// Stale queue or retained reservations in the same FIFO.
    pub fn pop(&mut self, id: QueueId) -> Result<Option<Removed<P>>, Error> {
        let key = self.index(id)?;
        if self.queue(key).held.count != 0 {
            return Err(Error::Busy);
        }
        self.remove_head(key)
    }

    /// Confirm the exact number of private reservations for one owner.
    pub(crate) fn validate_held(&self, owner: OwnerId, expected: usize) -> Result<(), Error> {
        let index = self.owner_index(owner)?;
        let held = self.owners.as_ref()[index]
            .queues
            .iter()
            .map(|queue| queue.held.count)
            .sum::<usize>();
        if held != expected {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Preflight a complete serialized multi-queue service reservation.
    /// No intervening registration, admission or reservation may consume
    /// the preflighted serial space before the batch is reserved.
    ///
    /// # Errors
    /// Stale or closed owner, insufficient queued packets, or identity
    /// exhaustion. Leaves all owners and receipts unchanged.
    pub fn preflight_reservations(&self, owner: OwnerId, count: usize) -> Result<(), Error> {
        let index = self.owner_index(owner)?;
        let slot = &self.owners.as_ref()[index];
        if slot.closing {
            return Err(Error::State);
        }
        let queued = slot
            .queues
            .iter()
            .map(|queue| queue.queued.count)
            .sum::<usize>();
        if count > queued {
            return Err(Error::Buffer);
        }
        self.serial
            .checked_add(u64::try_from(count).map_err(|_| Error::Exhausted)?)
            .ok_or(Error::Exhausted)?;
        Ok(())
    }

    /// Privately reserve the original head without releasing its slot or budget.
    ///
    /// # Errors
    /// Stale or closed queue, or exhausted reservation identity.
    pub fn reserve(&mut self, id: QueueId) -> Result<Option<Reserved<P>>, Error> {
        let key = self.index(id)?;
        if self.owners.as_ref()[key.owner].closing {
            return Err(Error::State);
        }
        if self.queue(key).queued.first.is_none() {
            return Ok(None);
        }
        let serial = self.next_serial()?;
        let Some((index, packet)) = self.take_head(key)? else {
            return Ok(None);
        };
        let reservation = Reservation {
            queue: id,
            serial,
            index,
        };
        self.packets.as_mut()[index].state = State::Held(reservation);
        self.append(key, Chain::Held, index);
        Ok(Some(Reserved {
            packet,
            reservation,
        }))
    }

    fn reservation_index(&self, reservation: Reservation) -> Result<Index, Error> {
        let key = self.index(reservation.queue)?;
        if !self.packets.as_ref().get(reservation.index).is_some_and(
            |slot| matches!(slot.state, State::Held(current) if current == reservation),
        ) {
            return Err(Error::Stale);
        }
        Ok(key)
    }

    /// Validate an exact held reservation before a multi-owner restoration.
    pub(crate) fn validate_reservation(&self, reservation: Reservation) -> Result<(), Error> {
        self.reservation_index(reservation).map(|_| ())
    }

    /// Restore a definitely never-accepted reservation and original packet.
    /// Arbitrary rollback order preserves original FIFO position and timestamp.
    /// A closed owner may restore for subsequent explicit teardown drainage.
    ///
    /// # Errors
    /// Returns the original packet on stale or already resolved reservation.
    pub fn restore(&mut self, reservation: Reservation, packet: P) -> Result<(), Rejected<P>> {
        let key = match self.reservation_index(reservation) {
            Ok(key) => key,
            Err(reason) => return Err(Rejected { reason, packet }),
        };
        let index = reservation.index;
        self.unlink(key, Chain::Held, index);
        let slots = self.packets.as_mut();
        slots[index].state = State::Queued(packet);
        let order = slots[index].order;
        // Search backward from the tail, so late reservation rollback usually
        // does not traverse the whole queue. Each queue is reference-bounded.
        let mut prev = self.owners.as_ref()[key.owner].queues[key.queue]
            .queued
            .last;
        while let Some(p) = prev {
            if slots[p].order < order {
                break;
            }
            prev = slots[p].prev;
        }
        self.insert_after(key, Chain::Queued, index, prev);
        Ok(())
    }

    /// Release a buffering credit after original packet ownership was accepted
    /// by the next domain. This is not physical terminal or ACK evidence.
    ///
    /// # Errors
    /// Stale or already resolved reservation.
    pub fn commit(&mut self, reservation: Reservation) -> Result<(), Error> {
        let key = self.reservation_index(reservation)?;
        self.unlink(key, Chain::Held, reservation.index);
        self.release(reservation.index, reservation.queue);
        Ok(())
    }

    /// Resolve every outstanding private reservation for one owner, after the
    /// caller proved all remaining held packets transferred to the next owner.
    /// Use only with a single serialized service transaction, restoring any
    /// definitely rejected suffix first. No queued packet is removed.
    ///
    /// # Errors
    /// Stale owner or inconsistent reservation metadata.
    pub fn commit_owner(&mut self, owner: OwnerId) -> Result<(), Error> {
        let index = self.owner_index(owner)?;
        for queue in 0..8 {
            let key = Index {
                owner: index,
                queue,
            };
            while let Some(slot) = self.queue(key).held.first {
                let State::Held(reservation) = self.packets.as_ref()[slot].state else {
                    return Err(Error::State);
                };
                self.commit(reservation)?;
            }
        }
        Ok(())
    }
}
