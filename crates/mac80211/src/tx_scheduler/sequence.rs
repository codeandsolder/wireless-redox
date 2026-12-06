// SPDX-License-Identifier: GPL-2.0-only
//! Exclusive peer/TID sequence ownership, independent of BA negotiation.

use super::{
    Error, OwnerSlot, PacketSlot, QueueSlot, Scheduler, Ticket,
    storage::{Flight, FlightPhase, PacketState},
};
use core::{num::NonZeroU16, ops::DerefMut};
use wireless_ieee80211::sequence::Sequence;

/// Qualified original sequence-number producer for a peer/TID.
/// The owner remains fixed until the entire peer is retired and fenced.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SequenceSource {
    /// Actual hardware/firmware encapsulation or sequence assignment.
    #[default]
    Device,
    /// Host owns the next unassigned sequence in the logical domain.
    Host(Sequence),
}

/// Next sequence evidence at an actual joined BA producer fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SequenceEvidence {
    /// Read the shared native host allocator, not a caller-supplied number.
    Host,
    /// Actual next sequence reported by the exclusive device owner.
    Device(Sequence),
}

/// Contiguous allocation for the actual independent sequence numbers in
/// one original physical emission owner.
///
/// Fragments of the same MSDU and
/// constituent MSDUs of one A-MSDU consume one shared sequence, not one each.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SequenceRange {
    first: Sequence,
    count: NonZeroU16,
}

impl SequenceRange {
    pub(super) const fn new(first: Sequence, count: NonZeroU16) -> Option<Self> {
        if count.get() > Sequence::HALF_RANGE {
            return None;
        }
        Some(Self { first, count })
    }

    /// Number of independent sequences, not number of DMA descriptors.
    #[must_use = "use the actual physical sequence geometry"]
    pub const fn count(self) -> NonZeroU16 {
        self.count
    }

    /// Exact sequence of this independently sequenced MPDU or fragment group.
    #[must_use = "write the original assigned sequence"]
    pub const fn at(self, index: u16) -> Option<Sequence> {
        if index < self.count.get() {
            Some(self.first.advance(index))
        } else {
            None
        }
    }
}

/// Original physical sequence responsibility carried by a publication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SequenceAssignment {
    /// Non-QoS/management numbering belongs to its separate interface owner.
    Other,
    /// Device assigns sequence numbers; no host counter is advanced.
    Device,
    /// Host-constructed MPDU set must use this exact allocated range.
    Host(SequenceRange),
}

// Retained ranges are ordered by absolute allocation serial, not wrapping
// on-air SN. The flight's existing slot.next links this intrusive list;
// the slot is no longer in a software FIFO while it is a flight.
#[derive(Clone, Copy, Debug)]
pub(super) struct Lease {
    pub(super) range: SequenceRange,
    serial: u64,
    previous: Option<usize>,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Host {
    next: u64,
    first: Option<usize>,
    last: Option<usize>,
}

impl Host {
    const fn sequence(self) -> Sequence {
        let bytes = self.next.to_le_bytes();
        Sequence::new(u16::from_le_bytes([bytes[0], bytes[1]]))
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) enum State {
    #[default]
    Device,
    Host(Host),
}

impl From<SequenceSource> for State {
    fn from(source: SequenceSource) -> Self {
        match source {
            SequenceSource::Device => Self::Device,
            SequenceSource::Host(next) => Self::Host(Host {
                next: u64::from(next.get()),
                first: None,
                last: None,
            }),
        }
    }
}

impl State {
    pub(super) const fn resolve(self, evidence: SequenceEvidence) -> Option<Sequence> {
        match (self, evidence) {
            (Self::Host(host), SequenceEvidence::Host) => Some(host.sequence()),
            (Self::Device, SequenceEvidence::Device(next)) => Some(next),
            _ => None,
        }
    }

    pub(super) const fn drained(self) -> bool {
        match self {
            Self::Device => true,
            Self::Host(host) => host.first.is_none() && host.last.is_none(),
        }
    }
}

impl<P, O, Q, S> Scheduler<P, O, Q, S>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<P>]>,
{
    fn sequence_lease(&self, index: usize) -> Result<Lease, Error> {
        match self.packets.get(index).map(|slot| &slot.state) {
            Some(PacketState::Flight(flight)) => flight.sequence.ok_or(Error::Stale),
            _ => Err(Error::Stale),
        }
    }

    // Assign once to the complete physical MPDU set of the original
    // reservation, after geometry is known. AQL and BA gates remain
    // authoritative, and actual BA window admission remains independent.
    pub(crate) fn assign_sequences(
        &mut self,
        ticket: Ticket,
        count: NonZeroU16,
    ) -> Result<SequenceRange, Error> {
        let flight = self.flight(ticket, FlightPhase::Reserved)?;
        let key = self.check_flight_gate(flight)?;
        let tid = key.traffic.tid().ok_or(Error::Invalid)?;
        let owner = self.owner_index(key.owner)?;
        let domain = usize::from(tid.get());
        let State::Host(mut host) = self.owners[owner].sequences[domain] else {
            return Err(Error::Invalid);
        };
        if let Some(lease) = flight.sequence {
            return if lease.range.count() == count {
                Ok(lease.range)
            } else {
                Err(Error::Busy)
            };
        }
        let range = SequenceRange::new(host.sequence(), count).ok_or(Error::Invalid)?;
        let end = host
            .next
            .checked_add(u64::from(count.get()))
            .ok_or(Error::Exhausted)?;
        if let Some(oldest) = host.first {
            let oldest = self.sequence_lease(oldest)?;
            if end
                .checked_sub(oldest.serial)
                .is_none_or(|span| span > u64::from(Sequence::HALF_RANGE))
            {
                return Err(Error::Busy);
            }
        }
        let index = ticket.0.index;
        if let Some(last) = host.last {
            self.sequence_lease(last)?;
            if self.packets[last].next.is_some() {
                return Err(Error::Stale);
            }
            self.packets[last].next = Some(index);
        } else {
            host.first = Some(index);
        }
        let lease = Lease {
            range,
            serial: host.next,
            previous: host.last,
        };
        host.next = end;
        host.last = Some(index);
        self.owners[owner].sequences[domain] = State::Host(host);
        self.packets[index].state = PacketState::Flight(Flight {
            sequence: Some(lease),
            ..flight
        });
        Ok(range)
    }

    // Remove one original allocation after a definite cancellation or
    // terminal retirement; out-of-order release never advances the oldest
    // retained serial past another live allocation.
    pub(super) fn retire_sequence(
        &mut self,
        owner: usize,
        queue: usize,
        flight: Flight,
    ) -> Result<(), Error> {
        let Some(lease) = flight.sequence else {
            return Ok(());
        };
        let tid = self.queues[queue]
            .key
            .and_then(|key| key.traffic.tid())
            .ok_or(Error::Stale)?;
        let domain = usize::from(tid.get());
        let State::Host(mut host) = self.owners[owner].sequences[domain] else {
            return Err(Error::Stale);
        };
        let index = flight.ticket.0.index;
        let next = self.packets[index].next;
        if let Some(previous) = lease.previous {
            self.sequence_lease(previous)?;
            if self.packets[previous].next != Some(index) {
                return Err(Error::Stale);
            }
        } else if host.first != Some(index) {
            return Err(Error::Stale);
        }
        if let Some(next) = next {
            if self.sequence_lease(next)?.previous != Some(index) {
                return Err(Error::Stale);
            }
        } else if host.last != Some(index) {
            return Err(Error::Stale);
        }
        if let Some(previous) = lease.previous {
            self.packets[previous].next = next;
        } else {
            host.first = next;
        }
        if let Some(next) = next {
            if let PacketState::Flight(flight) = &mut self.packets[next].state
                && let Some(next_lease) = &mut flight.sequence
            {
                next_lease.previous = lease.previous;
            }
        } else {
            host.last = lease.previous;
        }
        self.packets[index].next = None;
        self.owners[owner].sequences[domain] = State::Host(host);
        Ok(())
    }
}
