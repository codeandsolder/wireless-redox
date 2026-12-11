// SPDX-License-Identifier: GPL-2.0-only
//! Caller-allocated storage and opaque incarnation-qualified identities.

use super::PeerAssociation;
use super::sequence::{Lease, State};
use super::{Ac, BaState, Limits, effective_deficit};
use crate::tx_ba::DialogTokens;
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

/// Peer-wide BA sequence domain, independent of any physical link or FIFO.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BaDomain {
    pub(super) owner: OwnerId,
    pub(super) tid: Tid,
}

impl BaDomain {
    /// Original scheduler peer owner.
    #[must_use = "retain the peer incarnation across link retirement"]
    pub const fn owner(self) -> OwnerId {
        self.owner
    }

    /// Shared traffic identifier.
    #[must_use = "route callbacks to the same TID"]
    pub const fn tid(self) -> Tid {
        self.tid
    }
}

/// TX queue incarnation, independent of station/link numeric reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueId(pub(super) Identity);

/// Unique packet reservation, never a hardware descriptor index alone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket(pub(super) Identity);

/// Exact publication attempt for one original packet.
///
/// It is created before
/// staging so immutable DMA owners can carry it, then armed by the scheduler
/// before visibility. Retrying a definitely unpublished armed attempt creates
/// a new receipt even when the original reservation and AQL charge are retained.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "retain with the physical owner through retirement or definite rollback"]
pub struct Receipt {
    pub(super) ticket: Ticket,
    pub(super) attempt: NonZeroU64,
}

impl Receipt {
    /// Original reservation retained by this physical owner.
    ///
    /// Use it to cancel with the exact returned packet only when publication
    /// was never armed or the armed attempt has been definitely rolled back.
    #[must_use = "retain the original reservation for cancellation"]
    pub const fn reservation(self) -> Ticket {
        self.ticket
    }
}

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
    /// Negotiated control-port data, independent of ordinary data admission.
    /// None is non-QoS; Some is the actual WMM-classified TID.
    ControlPort(Option<Tid>),
    /// Management traffic (requires driver qualification).
    Management,
}

impl Traffic {
    pub(super) const fn tid(self) -> Option<Tid> {
        match self {
            Self::Data(tid) | Self::ControlPort(Some(tid)) => Some(tid),
            _ => None,
        }
    }

    pub(super) const fn ac(self, kind: OwnerKind) -> Ac {
        match (self, kind) {
            (Self::Management, _) => Ac::Voice,
            (Self::Data(tid) | Self::ControlPort(Some(tid)), OwnerKind::Peer) => Ac::from_tid(tid),
            _ => Ac::BestEffort,
        }
    }
}

/// A station/interface link and traffic queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueKey {
    /// Stable owner incarnation.
    pub owner: OwnerId,
    /// None is the implicit legacy link; Some(0..=14) is an explicit MLD link.
    /// ID 15 is reserved and rejected by the scheduler.
    pub link: Option<u8>,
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
    /// MLME controlled-port or association admission.
    Authorization = 64,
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

/// Fairness evidence for one owner's access category, separate from AQL.
/// In-flight packets may have a zero estimate, but still incur measured
/// airtime when their terminal receipt arrives.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct CreditState {
    pub(super) replenished_epoch: u64,
    pub(super) selected_epoch: u64,
    pub(super) outstanding: usize,
    pub(super) charged_since_selection: bool,
    pub(super) last_tx_metered: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct PeerIdentity {
    pub(super) lifetime: NonZeroU64,
    pub(super) association: PeerAssociation,
}

/// Storage for one station/interface, allocated before admission starts.
#[derive(Debug, Default)]
pub struct OwnerSlot {
    pub(super) id: Option<OwnerId>,
    pub(super) kind: OwnerKind,
    pub(super) peer: Option<PeerIdentity>,
    pub(super) closing: bool,
    pub(super) pause: Option<NonZeroU64>,
    pub(super) weight: u16,
    pub(super) airtime: [Airtime; 4],
    pub(super) credit: [CreditState; 4],
    pub(super) limits: Option<[Limits; 4]>,
    pub(super) ba: [Option<BaState>; 8],
    pub(super) tokens: DialogTokens,
    pub(super) sequences: [State; 16],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum RoundVisit {
    #[default]
    Unvisited,
    Selected(u64),
    Reserved(u64),
}

impl RoundVisit {
    pub(super) const fn visited_in(self, round: u64) -> bool {
        matches!(self, Self::Selected(value) | Self::Reserved(value) if value == round)
    }

    pub(super) const fn declined_in(self, round: u64) -> bool {
        matches!(self, Self::Selected(value) if value == round)
    }

    pub(super) const fn note_reservation(&mut self) {
        if let Self::Selected(round) = *self {
            *self = Self::Reserved(round);
        }
    }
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
    pub(super) visit: RoundVisit,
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
    pub(super) phase: FlightPhase,
    pub(super) attempt: u64,
    pub(super) sequence: Option<Lease>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum FlightPhase {
    Reserved,
    Armed,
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
///
/// The driver must keep the original packet with its exact ticket through
/// staging, publication and terminal retirement. Dropping the owner without
/// canceling or completing its receipt leaks admission credits.
#[derive(Debug)]
#[must_use = "retain the original packet and discharge its reservation"]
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

    /// Move the original packet and its receipt into the physical owner.
    /// A staging failure must return both; never reconstruct the ticket
    /// from a recycled hardware descriptor or station index.
    #[must_use = "retain the exact receipt with the original packet"]
    pub fn into_parts(self) -> (P, Ticket) {
        (self.packet, self.ticket)
    }

    /// Identity to bind to the driver's exact completion owner.
    #[must_use = "associate the exact receipt with the physical owner"]
    pub const fn ticket(&self) -> Ticket {
        self.ticket
    }
}
