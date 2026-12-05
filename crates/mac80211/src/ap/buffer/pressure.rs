// SPDX-License-Identifier: GPL-2.0-only
//! Reference PS pressure and per-owner admission.

use super::{
    AP_MAX_BC_BUFFER, Error, Index, Kind, OwnerSlot, PacketSlot, Pool, QueueId, Rejected, Removed,
    STA_MAX_TX_BUFFER,
};

impl<P, O, S> Pool<P, O, S>
where
    O: AsRef<[OwnerSlot]> + AsMut<[OwnerSlot]>,
    S: AsRef<[PacketSlot<P>]> + AsMut<[PacketSlot<P>]>,
{
    // MLO may have separate host group queues, but the original reference
    // budget and pressure eviction are per AP interface, not per link.
    // The intrusive group chain avoids walking unrelated stations on every
    // multicast admission; its links change only on registration/retirement.
    fn group_pressure(&self, mut owner: usize) -> (usize, Option<Index>) {
        let owners = self.owners.as_ref();
        while let Some(previous) = owners[owner].group_previous {
            owner = previous;
        }
        let mut current = Some(owner);
        let mut total = 0;
        let mut oldest = None;
        let mut oldest_order = u64::MAX;
        while let Some(owner) = current {
            let slot = &owners[owner];
            let queue = &slot.queues[0];
            total += queue.counts().pending();
            if let Some(head) = queue.queued.first {
                let order = self.packets.as_ref()[head].order;
                if oldest.is_none() || order < oldest_order {
                    oldest_order = order;
                    oldest = Some(Index { owner, queue: 0 });
                }
            }
            current = slot.group_next;
        }
        (total, oldest)
    }

    fn group_victim(&self, owner: usize) -> Option<Index> {
        let slot = &self.owners.as_ref()[owner];
        if !matches!(slot.kind, Some(Kind::Group(_))) || slot.group_previous.is_some() {
            return None;
        }
        self.group_pressure(owner).1
    }

    fn station_victim(&self, owner: usize) -> Option<Index> {
        if !matches!(self.owners.as_ref()[owner].kind, Some(Kind::Station(_))) {
            return None;
        }
        (0..4)
            .rev()
            .find(|&queue| self.owners.as_ref()[owner].queues[queue].queued.count != 0)
            .map(|queue| Index { owner, queue })
    }

    fn local_pressure(&self, key: Index, id: QueueId) -> (usize, usize, Option<Index>) {
        if matches!(id.class(), super::Class::Group) {
            let (total, victim) = self.group_pressure(key.owner);
            (total, AP_MAX_BC_BUFFER, victim)
        } else {
            let queue = self.queue(key);
            let victim = (queue.queued.count != 0 && !id.class().filtered()).then_some(key);
            (queue.counts().pending(), STA_MAX_TX_BUFFER, victim)
        }
    }

    fn pressure_plan(&self, local: Option<Index>) -> (usize, bool) {
        let mut count = 0;
        let mut includes_local = false;
        for owner in 0..self.owners.as_ref().len() {
            if let Some(victim) = self
                .group_victim(owner)
                .or_else(|| self.station_victim(owner))
            {
                count += 1;
                includes_local |= local == Some(victim);
            }
        }
        (count, includes_local)
    }

    fn write_victim(
        &mut self,
        victim: Index,
        output: &mut [Option<Removed<P>>],
        count: &mut usize,
    ) -> Result<(), Error> {
        let slot = output.get_mut(*count).ok_or(Error::Buffer)?;
        if let Some(removed) = self.remove_head(victim)? {
            *slot = Some(removed);
            *count += 1;
        }
        Ok(())
    }

    fn purge(&mut self, output: &mut [Option<Removed<P>>], count: &mut usize) -> Result<(), Error> {
        // The reference visits AP group FIFOs first, then one lowest-priority
        // normal AC per station. Never evict a filtered or held packet.
        for owner in 0..self.owners.as_ref().len() {
            if let Some(victim) = self.group_victim(owner) {
                self.write_victim(victim, output, count)?;
            }
        }
        for owner in 0..self.owners.as_ref().len() {
            if let Some(victim) = self.station_victim(owner) {
                self.write_victim(victim, output, count)?;
            }
        }
        Ok(())
    }

    /// Admit an original packet, enforcing the local and shared radio budgets.
    ///
    /// At the normal/group threshold, evict one oldest group packet per AP
    /// and one oldest packet from each station's lowest nonempty normal AC.
    /// At a local limit, evict the oldest eligible packet of that FIFO (or
    /// aggregate AP group). Filtered retries reject rather than evict.
    /// Reserved credits cannot be evicted. Return all removed owners in the
    /// caller's empty scratch slots, for TIM updates and disposal outside
    /// the owner lock. Ordinary admission does not scan other stations.
    ///
    /// # Errors
    /// Returns the original incoming packet on stale/closed registration,
    /// exhausted identity, all-held capacity, or insufficient output slots.
    /// All expected admission errors precede ownership mutation.
    pub fn admit(
        &mut self,
        id: QueueId,
        packet: P,
        queued_at: u64,
        output: &mut [Option<Removed<P>>],
    ) -> Result<usize, Rejected<P>> {
        let key = match self.index(id) {
            Ok(key) => key,
            Err(reason) => return Err(Rejected { reason, packet }),
        };
        if self.owners.as_ref()[key.owner].closing {
            return Err(Rejected {
                reason: Error::State,
                packet,
            });
        }
        let (used, limit, candidate) = self.local_pressure(key, id);
        let local = if used >= limit {
            let Some(victim) = candidate else {
                return Err(Rejected {
                    reason: Error::Buffer,
                    packet,
                });
            };
            Some(victim)
        } else {
            None
        };
        if id.class().filtered() {
            if self.filtered >= self.limits.filtered {
                return Err(Rejected {
                    reason: Error::Buffer,
                    packet,
                });
            }
            let order = match self.next_serial() {
                Ok(order) => order,
                Err(reason) => return Err(Rejected { reason, packet }),
            };
            self.insert_packet(key, id, order, queued_at, packet)?;
            return Ok(0);
        }
        let at_pressure = self.normal >= self.limits.normal;
        if self.limits.normal == 0 {
            return Err(Rejected {
                reason: Error::Buffer,
                packet,
            });
        }
        let (purged, included) = if at_pressure {
            self.pressure_plan(local)
        } else {
            (0, false)
        };
        if at_pressure && purged == 0 {
            return Err(Rejected {
                reason: Error::Buffer,
                packet,
            });
        }
        let extra = local.filter(|_| !included);
        let required = purged + usize::from(extra.is_some());
        if output
            .get(..required)
            .is_none_or(|slots| slots.iter().any(Option::is_some))
        {
            return Err(Rejected {
                reason: Error::Buffer,
                packet,
            });
        }
        let order = match self.next_serial() {
            Ok(order) => order,
            Err(reason) => return Err(Rejected { reason, packet }),
        };
        let mut count = 0;
        if at_pressure && let Err(reason) = self.purge(output, &mut count) {
            return Err(Rejected { reason, packet });
        }
        if let Some(victim) = extra
            && let Err(reason) = self.write_victim(victim, output, &mut count)
        {
            return Err(Rejected { reason, packet });
        }
        self.insert_packet(key, id, order, queued_at, packet)?;
        Ok(count)
    }
}
