// SPDX-License-Identifier: GPL-2.0-only
//! Caller-allocated storage and opaque incarnation-qualified identities.

use super::{Ac, Limits, effective_deficit};
use core::num::{NonZeroU16, NonZeroU64};
use wireless_ieee80211::qos::Tid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Identity {
    pub(super) epoch: NonZeroU64,
    pub(super) serial: NonZeroU64,
    pub(super) index: usize,
}

/// Station or interface incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerId(pub(super) Identity);

/// TX queue incarnation, independent of station/link numeric reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueId(pub(super) Identity);

/// Unique outstanding packet receipt, never a hardware descriptor index alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket(pub(super) Identity);

/// An owner is either a peer or an interface-level (no-peer) queue domain.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OwnerKind {
    /// Station, including a multi-link station sharing one AC deficit.
    #[default]
    Peer,
    /// Interface traffic without a station, e.g. broadcast or management.
    Interface,
}

/// Queue's traffic domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Traffic {
    /// `QoS` data traffic identifier.
    Data(Tid),
    /// Non-QoS data.
    NonQos,
    /// Management traffic (requires driver qualification).
    Management,
}

impl Traffic {
    pub(super) const fn ac(self, kind: OwnerKind) -> Ac {
        match (self, kind) {
            (Self::Management, _) => Ac::Voice,
            (Self::Data(tid), OwnerKind::Peer) => Ac::from_tid(tid),
            _ => Ac::BestEffort,
        }
    }
}

/// A station/interface link and traffic queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueKey {
    /// Stable owner incarnation.
    pub owner: OwnerId,
    /// IEEE link identifier (0–15, zero for single-link operation).
    pub link: u8,
    /// Traffic domain.
    pub traffic: Traffic,
}

/// Independent stop reasons. Clearing one reason must not clear another.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum StopReason {
    /// Hardware/firmware backpressure.
    Driver = 1,
    /// Block Ack agreement transition.
    Aggregation = 2,
    /// Peer power save.
    PowerSave = 4,
    /// Channel or link suspension.
    Channel = 8,
    /// Explicit flush.
    Flush = 16,
    /// Device recovery.
    Recovery = 32,
}

/// Per-owner AC accounting snapshot.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Airtime {
    /// Estimated airtime reserved or published but not terminal.
    pub pending_us: u64,
    /// Measured TX airtime.
    pub tx_us: u64,
    /// Measured RX airtime.
    pub rx_us: u64,
    /// Deficit before accounting for estimates.
    pub deficit_us: i64,
    /// Last time a queue for this AC became active, in microseconds.
    pub last_active: Option<u64>,
}

impl Airtime {
    pub(super) fn new(weight: NonZeroU16) -> Self {
        Self {
            deficit_us: i64::from(weight.get()),
            ..Self::default()
        }
    }

    pub(super) fn active(self, now: u64, interval: u64) -> bool {
        self.last_active
            .is_some_and(|last| now.wrapping_sub(last) <= interval)
    }

    /// Deficit used by the scheduler, including outstanding AQL estimates.
    #[must_use = "use the deficit after pending airtime"]
    pub fn effective_deficit(self) -> i64 {
        effective_deficit(self.deficit_us, self.pending_us)
    }
}

/// Storage for one station/interface, allocated before admission starts.
#[derive(Debug, Default)]
pub struct OwnerSlot {
    pub(super) id: Option<OwnerId>,
    pub(super) kind: OwnerKind,
    pub(super) closing: bool,
    pub(super) weight: u16,
    pub(super) airtime: [Airtime; 4],
    pub(super) limits: Option<[Limits; 4]>,
}

/// Storage for one TXQ, allocated in process context.
#[derive(Debug, Default)]
pub struct QueueSlot {
    pub(super) id: Option<QueueId>,
    pub(super) key: Option<QueueKey>,
    pub(super) ac: Option<Ac>,
    pub(super) closing: bool,
    pub(super) stops: u8,
    pub(super) selected: bool,
    pub(super) round: u64,
    pub(super) active: bool,
    pub(super) previous: Option<usize>,
    pub(super) next: Option<usize>,
    pub(super) first: Option<usize>,
    pub(super) last: Option<usize>,
    pub(super) queued: usize,
    pub(super) outstanding: usize,
}

#[derive(Debug)]
pub(super) enum PacketState<P> {
    Free,
    Queued(P),
    Flight(Flight),
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Flight {
    pub(super) ticket: Ticket,
    pub(super) queue: QueueId,
    pub(super) estimate: u16,
    pub(super) published: bool,
}

/// Storage for one queued packet or outstanding packet credit. Moving a
/// packet through this slot does not allocate or copy packet bytes.
#[derive(Debug)]
pub struct PacketSlot<P> {
    pub(super) state: PacketState<P>,
    pub(super) next: Option<usize>,
    pub(super) order: u64,
}

impl<P> Default for PacketSlot<P> {
    fn default() -> Self {
        Self {
            state: PacketState::Free,
            next: None,
            order: 0,
        }
    }
}

/// A packet removed from a queue but not committed to a physical producer.
/// The driver must cancel or publish this owner; dropping it leaks admission
/// credits and prevents the queue from retiring.
#[derive(Debug)]
#[must_use = "publish or cancel the reservation to release its credits"]
pub struct Dispatch<P> {
    pub(super) packet: P,
    pub(super) ticket: Ticket,
}

impl<P> Dispatch<P> {
    /// Borrow the original packet for descriptor construction.
    #[must_use = "use the borrowed packet owner"]
    pub const fn packet(&self) -> &P {
        &self.packet
    }

    /// Mutably borrow the original packet for DMA mapping preparation.
    pub const fn packet_mut(&mut self) -> &mut P {
        &mut self.packet
    }

    /// Identity to bind to the driver's exact completion owner.
    #[must_use = "associate the exact receipt with the physical owner"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }
}

/// A packet committed to a physical producer. Complete only on an actual
/// terminal release or after all physical producers are demonstrably fenced.
#[derive(Debug)]
#[must_use = "retain until terminal completion releases the credits"]
pub struct Published<P> {
    pub(super) packet: P,
    pub(super) ticket: Ticket,
}

impl<P> Published<P> {
    /// Borrow the original packet.
    #[must_use = "use the borrowed packet owner"]
    pub const fn packet(&self) -> &P {
        &self.packet
    }

    /// Exact host receipt to associate with the producer's owner table.
    #[must_use = "associate the exact receipt with the physical owner"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }

    /// Move the packet into a driver-owned mapping/descriptor owner while
    /// retaining the exact scheduler receipt.
    pub fn map<Q>(self, f: impl FnOnce(P) -> Q) -> Published<Q> {
        Published {
            packet: f(self.packet),
            ticket: self.ticket,
        }
    }
}
