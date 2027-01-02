// SPDX-License-Identifier: GPL-2.0-only
//! Native TXQ ownership, weighted airtime scheduling and AQL.
//!
//! The physical adapter supplies storage, airtime estimates, time and a
//! serialization domain. Packet owners move, never their payload bytes.
//! Reserve before DMA staging, arm before the hardware doorbell and
//! complete only on terminal evidence for the original packet. A definite
//! pre-doorbell rollback permits cancellation or retry; ambiguous publication
//! must retain the armed receipt through fenced recovery. The caller serializes
//! these transitions with the physical publication and completion domains.
//! Queue and station retirement await all outstanding credits.
//! See Linux backports 7.2 net/mac80211/tx.c and `sta_info.c` for the
//! scheduling and accounting policy; no Linux object layouts are required.

mod peer_pause;
mod policy;
mod sequence;
mod storage;

mod classify;
pub use classify::{PriorityInput, QosMap};
pub use peer_pause::PeerPause;
pub use policy::{Ac, Limits, Policy, Priority, Wmm, effective_deficit, estimate_us};
pub use sequence::{SequenceAssignment, SequenceEvidence, SequenceRange, SequenceSource};
pub use storage::{
    Airtime, BaDomain, Dispatch, OwnerId, OwnerKind, OwnerSlot, PacketSlot, QueueId, QueueKey,
    QueueSlot, Receipt, StopReason, Ticket, Traffic,
};

use crate::tx_ba::{self, TxDisposition};
use core::{
    marker::PhantomData,
    num::{NonZeroU16, NonZeroU64},
    ops::DerefMut,
};
use storage::{Flight, FlightPhase, Identity, PacketState, PeerIdentity, RoundVisit};

/// Original logical association owning the scheduler peer. Retain the
/// actual role and incarnation, not a driver-supplied numeric alias.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PeerAssociation {
    Station(crate::mlme::ConnectionId),
    Ap(crate::ap::lifecycle::Association),
    Group(crate::ap::lifecycle::LinkIdentity),
}

/// One BA owner resides in its peer/TID, independent of link queues.
#[derive(Debug)]
pub(crate) struct BaState {
    pub(crate) session: tx_ba::Session,
    pub(crate) delba: Option<(tx_ba::SessionId, tx_ba::Delba)>,
}

/// State or resource failure without transferring packet ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// An owner or queue incarnation no longer exists.
    Stale,
    /// Storage is exhausted.
    Full,
    /// A numeric identity cannot be reused or wrapped.
    Exhausted,
    /// A queue with this key already exists.
    Duplicate,
    /// Invalid link number or storage already contains live state.
    Invalid,
    /// Admission stopped or the queue is closing.
    Stopped,
    /// Queue has no packet available.
    Empty,
    /// AQL admission currently rejects this queue.
    Airtime,
    /// Operation requires a selected queue or a fully drained closed owner.
    Busy,
}

/// An enqueue failure retains the original packet owner.
#[derive(Debug)]
pub struct Rejected<P> {
    /// Failure reason.
    pub reason: Error,
    /// Unmodified packet owner.
    pub packet: P,
}

/// Result of a bounded scheduler traversal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Selection {
    /// Selected queue; return it after the driver finishes dequeuing.
    Ready(QueueId),
    /// Round ended, no queue, stopped AC or every queue AQL-blocked.
    Blocked,
    /// Negative deficit replenished; retry the same round in another bounded pass.
    Retry,
}

enum RoundScan {
    Selected(Selection),
    DebtOnly(u64),
}

/// Cancellation policy for an unpublished reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cancel {
    /// Return the original packet to the caller.
    Return,
    /// Restore the original FIFO position unless closing or flushing.
    Requeue,
}

/// Queue state snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueState {
    /// Packets still owned by the software queue.
    pub queued: usize,
    /// Reserved or published packets held outside the software queue.
    pub outstanding: usize,
    /// Queue admission is permanently closed.
    pub closing: bool,
    /// Independent queue or hardware AC stop reasons are present.
    pub stopped: bool,
}

/// Terminal outcome; only terminal driver receipts may produce this.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// Actual measured TX airtime (including retries if reported),
    /// independent of ACK status.
    Measured(u32),
    /// Terminal release (including drop or fenced reclaim) without measured
    /// airtime. This is neither ACK nor transmission evidence.
    Unmeasured,
}

#[derive(Clone, Copy, Debug, Default)]
struct Active {
    first: Option<usize>,
    last: Option<usize>,
    count: usize,
    round: u64,
    credit_epoch: u64,
    enabled: bool,
    stops: u8,
    pending: u64,
}

/// Original storage returned when constructing from nonempty arenas fails.
#[derive(Debug)]
pub struct InvalidStorage<O, Q, S> {
    /// Original owner slots.
    pub owners: O,
    /// Original queue slots.
    pub queues: Q,
    /// Original packet slots, possibly still containing owners.
    pub packets: S,
}

/// Serialized native MAC scheduler owning preallocated owner, TXQ and packet arenas.
/// An epoch must be unique for the lifetime of every outstanding driver receipt.
#[derive(Debug)]
pub struct Scheduler<P, O, Q, S> {
    epoch: NonZeroU64,
    serial: u64,
    policy: Policy,
    owners: O,
    queues: Q,
    packets: S,
    packet_type: PhantomData<P>,
    free: Option<usize>,
    active: [Active; 4],
    total: u64,
}

impl<P, O, Q, S> Scheduler<P, O, Q, S>
where
    O: DerefMut<Target = [OwnerSlot]>,
    Q: DerefMut<Target = [QueueSlot]>,
    S: DerefMut<Target = [PacketSlot<P>]>,
{
    /// Take ownership of empty, caller-allocated arenas (heap or borrowed).
    /// No allocation happens in this core. Use a fresh epoch for every new
    /// scheduler, including after recovering the empty storage.
    ///
    /// # Errors
    /// Returns all original arenas if any slot still contains live state.
    pub fn new(
        epoch: NonZeroU64,
        policy: Policy,
        owners: O,
        queues: Q,
        mut packets: S,
    ) -> Result<Self, InvalidStorage<O, Q, S>> {
        if owners.iter().any(|slot| slot.id.is_some())
            || queues.iter().any(|slot| slot.id.is_some())
            || packets
                .iter()
                .any(|slot| !matches!(slot.state, PacketState::Free))
        {
            return Err(InvalidStorage {
                owners,
                queues,
                packets,
            });
        }
        let mut free = None;
        for (index, slot) in packets.iter_mut().enumerate().rev() {
            slot.next = free;
            free = Some(index);
        }
        Ok(Self {
            epoch,
            serial: 0,
            policy,
            owners,
            queues,
            packets,
            packet_type: PhantomData,
            free,
            active: [Active::default(); 4],
            total: 0,
        })
    }

    /// Detach the allocated arenas from an owning slot after all retirement.
    /// Use a fresh epoch when reusing the arenas.
    ///
    /// # Errors
    /// Stale for an empty slot; Busy if any live ownership remains.
    /// Both leave the original slot unchanged.
    pub fn take_empty(slot: &mut Option<Self>) -> Result<(O, Q, S), Error> {
        let scheduler = slot.as_ref().ok_or(Error::Stale)?;
        if !scheduler.drained() {
            return Err(Error::Busy);
        }
        let scheduler = slot.take().ok_or(Error::Stale)?;
        Ok((scheduler.owners, scheduler.queues, scheduler.packets))
    }

    /// Every queue, peer and original packet receipt has retired.
    #[must_use = "do not release live scheduler storage"]
    pub fn drained(&self) -> bool {
        self.owners.iter().all(|slot| slot.id.is_none())
            && self.queues.iter().all(|slot| slot.id.is_none())
            && self
                .packets
                .iter()
                .all(|slot| matches!(slot.state, PacketState::Free))
    }

    fn identity(&mut self, index: usize) -> Result<Identity, Error> {
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = serial.get();
        Ok(Identity {
            epoch: self.epoch,
            serial,
            index,
        })
    }

    fn owner_index(&self, id: OwnerId) -> Result<usize, Error> {
        let index = id.0.index;
        if self
            .owners
            .get(index)
            .is_some_and(|slot| slot.id == Some(id))
        {
            Ok(index)
        } else {
            Err(Error::Stale)
        }
    }

    fn queue_index(&self, id: QueueId) -> Result<usize, Error> {
        let index = id.0.index;
        if self
            .queues
            .get(index)
            .is_some_and(|slot| slot.id == Some(id))
        {
            Ok(index)
        } else {
            Err(Error::Stale)
        }
    }

    fn domain(&self, index: usize) -> Result<(usize, Ac), Error> {
        let queue = &self.queues[index];
        let key = queue.key.ok_or(Error::Stale)?;
        Ok((self.owner_index(key.owner)?, queue.ac.ok_or(Error::Stale)?))
    }

    /// Register a fresh station or interface incarnation.
    ///
    /// # Errors
    /// Full or Exhausted when the arena or identity space is exhausted.
    pub fn add_owner(&mut self, kind: OwnerKind) -> Result<OwnerId, Error> {
        self.register_owner(kind, None)
    }

    /// Register the actual native peer incarnation exactly once.
    pub(crate) fn add_peer(
        &mut self,
        lifetime: NonZeroU64,
        association: PeerAssociation,
        sequences: [SequenceSource; 16],
    ) -> Result<OwnerId, Error> {
        if self.owners.iter().any(|slot| {
            slot.peer
                .is_some_and(|peer| peer.lifetime == lifetime || peer.association == association)
        }) {
            return Err(Error::Duplicate);
        }
        let id = self.register_owner(
            OwnerKind::Peer,
            Some(PeerIdentity {
                lifetime,
                association,
            }),
        )?;
        self.owners[id.0.index].sequences = sequences.map(sequence::State::from);
        Ok(id)
    }

    pub(crate) fn add_group(
        &mut self,
        lifetime: NonZeroU64,
        link: crate::ap::lifecycle::LinkIdentity,
    ) -> Result<OwnerId, Error> {
        let association = PeerAssociation::Group(link);
        if self.owners.iter().any(|slot| {
            slot.peer
                .is_some_and(|peer| peer.lifetime == lifetime || peer.association == association)
        }) {
            return Err(Error::Duplicate);
        }
        self.register_owner(
            OwnerKind::Interface,
            Some(PeerIdentity {
                lifetime,
                association,
            }),
        )
    }

    fn register_owner(
        &mut self,
        kind: OwnerKind,
        peer: Option<PeerIdentity>,
    ) -> Result<OwnerId, Error> {
        let index = self
            .owners
            .iter()
            .position(|slot| slot.id.is_none())
            .ok_or(Error::Full)?;
        let id = OwnerId(self.identity(index)?);
        self.owners[index] = OwnerSlot {
            id: Some(id),
            kind,
            peer,
            closing: false,
            weight: self.policy.weight.get(),
            airtime: [Airtime::new(self.policy.weight); 4],
            ..OwnerSlot::default()
        };
        Ok(id)
    }

    /// Update a peer's future scheduling quantum without discarding its debt.
    ///
    /// # Errors
    /// Stale if the owner no longer exists.
    pub fn set_weight(&mut self, id: OwnerId, weight: NonZeroU16) -> Result<(), Error> {
        let index = self.owner_index(id)?;
        self.owners[index].weight = weight.get();
        Ok(())
    }

    /// Set per-peer limits (None restores physical-device defaults).
    ///
    /// # Errors
    /// Stale if the owner no longer exists.
    pub fn set_limits(&mut self, id: OwnerId, limits: Option<[Limits; 4]>) -> Result<(), Error> {
        let index = self.owner_index(id)?;
        self.owners[index].limits = limits;
        Ok(())
    }

    /// Register a per-link traffic queue. Management queues are registered
    /// only when the physical driver supports that traffic domain.
    ///
    /// # Errors
    /// Invalid link, stale or closing owner, duplicate key or exhausted storage.
    pub fn add_queue(&mut self, key: QueueKey) -> Result<QueueId, Error> {
        if key.link.is_some_and(|link| link >= 15) {
            return Err(Error::Invalid);
        }
        let owner = self.owner_index(key.owner)?;
        if self.owners[owner].closing || self.owners[owner].pause.is_some() {
            return Err(Error::Stopped);
        }
        if self.queues.iter().any(|slot| slot.key == Some(key)) {
            return Err(Error::Duplicate);
        }
        let index = self
            .queues
            .iter()
            .position(|slot| slot.id.is_none())
            .ok_or(Error::Full)?;
        let stops = match Self::disposition(&self.owners[owner], key) {
            TxDisposition::Closed => return Err(Error::Stopped),
            TxDisposition::Held => StopReason::Aggregation as u8,
            _ => 0,
        };
        let id = QueueId(self.identity(index)?);
        self.queues[index] = QueueSlot {
            id: Some(id),
            key: Some(key),
            ac: Some(key.traffic.ac(self.owners[owner].kind)),
            stops,
            ..QueueSlot::default()
        };
        Ok(id)
    }

    fn same_tid(domain: BaDomain, key: QueueKey) -> bool {
        domain.owner == key.owner && key.traffic.tid() == Some(domain.tid)
    }

    fn domain_for(key: QueueKey) -> Result<BaDomain, Error> {
        let tid = key
            .traffic
            .tid()
            .filter(|tid| tid.get() < 8)
            .ok_or(Error::Invalid)?;
        Ok(BaDomain {
            owner: key.owner,
            tid,
        })
    }

    pub(crate) fn register_ba(
        &mut self,
        id: QueueId,
        caps: tx_ba::Capabilities,
    ) -> Result<BaDomain, Error> {
        let index = self.queue_index(id)?;
        let key = self.key(id)?;
        if !matches!(key.traffic, Traffic::Data(_)) {
            return Err(Error::Invalid);
        }
        let domain = Self::domain_for(key)?;
        let owner = self.owner_index(domain.owner)?;
        let slot = &self.owners[owner];
        let peer = slot.peer.ok_or(Error::Invalid)?.lifetime;
        if slot.closing || slot.pause.is_some() || self.queues[index].closing {
            return Err(Error::Stopped);
        }
        if slot.ba[usize::from(domain.tid.get())].is_some() {
            return Err(Error::Duplicate);
        }
        self.ba_fenced(domain)?;
        self.owners[owner].ba[usize::from(domain.tid.get())] = Some(BaState {
            session: tx_ba::Session::new(peer, domain.tid, caps),
            delba: None,
        });
        Ok(domain)
    }

    pub(crate) fn ba_domain(&self, id: QueueId) -> Result<BaDomain, Error> {
        let domain = Self::domain_for(self.key(id)?)?;
        self.ba(domain)?;
        Ok(domain)
    }

    pub(crate) fn ba_domains(
        &self,
        owner: OwnerId,
    ) -> Result<impl Iterator<Item = BaDomain> + '_, Error> {
        let slot = &self.owners[self.owner_index(owner)?];
        Ok(slot.ba.iter().enumerate().filter_map(move |(i, state)| {
            state.as_ref()?;
            Some(BaDomain {
                owner,
                tid: wireless_ieee80211::qos::Tid::new(u8::try_from(i).ok()?)?,
            })
        }))
    }

    pub(crate) fn ba(&self, domain: BaDomain) -> Result<&BaState, Error> {
        self.owners[self.owner_index(domain.owner)?]
            .ba
            .get(usize::from(domain.tid.get()))
            .and_then(Option::as_ref)
            .ok_or(Error::Stale)
    }

    pub(crate) fn ba_mut(&mut self, domain: BaDomain) -> Result<&mut BaState, Error> {
        let owner = self.owner_index(domain.owner)?;
        self.owners[owner]
            .ba
            .get_mut(usize::from(domain.tid.get()))
            .and_then(Option::as_mut)
            .ok_or(Error::Stale)
    }

    pub(crate) fn ba_begin(
        &mut self,
        domain: BaDomain,
    ) -> Result<(&mut BaState, &mut tx_ba::DialogTokens), Error> {
        let owner = self.owner_index(domain.owner)?;
        let slot = &mut self.owners[owner];
        if slot.closing || slot.pause.is_some() {
            return Err(Error::Stopped);
        }
        let ba = slot
            .ba
            .get_mut(usize::from(domain.tid.get()))
            .and_then(Option::as_mut)
            .ok_or(Error::Stale)?;
        Ok((ba, &mut slot.tokens))
    }

    pub(crate) fn ba_fenced(&self, domain: BaDomain) -> Result<(), Error> {
        self.owner_index(domain.owner)?;
        if self.queues.iter().any(|slot| {
            slot.key.is_some_and(|key| Self::same_tid(domain, key))
                && (slot.selected || slot.outstanding != 0)
        }) {
            return Err(Error::Busy);
        }
        Ok(())
    }

    pub(crate) fn ba_gate(
        &mut self,
        domain: BaDomain,
        stop: bool,
        close: bool,
        now: u64,
    ) -> Result<(), Error> {
        self.ba(domain)?;
        for index in 0..self.queues.len() {
            if self.queues[index]
                .key
                .is_some_and(|key| Self::same_tid(domain, key))
                && let Some(queue) = self.queues[index].id
            {
                if close {
                    self.close_queue(queue)?;
                } else {
                    self.stop_queue(queue, StopReason::Aggregation, stop, now)?;
                }
            }
        }
        Ok(())
    }

    fn disposition(owner: &OwnerSlot, key: QueueKey) -> TxDisposition {
        let Some(ba) = key
            .traffic
            .tid()
            .and_then(|tid| owner.ba.get(usize::from(tid.get())))
            .and_then(Option::as_ref)
        else {
            return TxDisposition::Legacy;
        };
        if ba.delba.is_some() {
            return TxDisposition::Held;
        }
        ba.session.disposition(true)
    }

    /// Negotiated peer/TID aggregation owner; constant-time publication check.
    pub(crate) fn ba_disposition(&self, id: QueueId) -> Result<TxDisposition, Error> {
        let key = self.key(id)?;
        Ok(Self::disposition(
            &self.owners[self.owner_index(key.owner)?],
            key,
        ))
    }

    /// Retrieve the queue's owner, link and TID.
    ///
    /// # Errors
    /// Stale if the queue no longer exists.
    pub fn key(&self, id: QueueId) -> Result<QueueKey, Error> {
        self.queues[self.queue_index(id)?].key.ok_or(Error::Stale)
    }

    /// Enumerate exact registered queues for one owner, including closed ones.
    ///
    /// # Errors
    /// Stale owner.
    pub fn owner_queues(&self, id: OwnerId) -> Result<impl Iterator<Item = QueueId> + '_, Error> {
        self.owner_index(id)?;
        Ok(self
            .queues
            .iter()
            .filter_map(move |slot| slot.key.filter(|key| key.owner == id).and(slot.id)))
    }

    /// Borrow the original queued head for qualified route validation.
    ///
    /// # Errors
    /// Stale or empty queue.
    pub(crate) fn head(&self, id: QueueId) -> Result<&P, Error> {
        let slot = self.queues[self.queue_index(id)?]
            .first
            .ok_or(Error::Empty)?;
        match &self.packets[slot].state {
            PacketState::Queued(packet) => Ok(packet),
            _ => Err(Error::Stale),
        }
    }

    /// Recover the queue bound to an exact unarmed reservation.
    pub(crate) fn reserved_queue(&self, ticket: Ticket) -> Result<QueueId, Error> {
        Ok(self.flight(ticket, FlightPhase::Reserved)?.queue)
    }

    /// Queue occupancy and stop state.
    ///
    /// # Errors
    /// Stale if the queue no longer exists.
    pub fn queue_state(&self, id: QueueId) -> Result<QueueState, Error> {
        let index = self.queue_index(id)?;
        let slot = &self.queues[index];
        Ok(QueueState {
            queued: slot.queued,
            outstanding: slot.outstanding,
            closing: slot.closing,
            stopped: self.stop_mask(index) != 0,
        })
    }

    /// Read shared station/AC counters.
    ///
    /// # Errors
    /// Stale if the owner no longer exists.
    pub fn airtime(&self, id: OwnerId, ac: Ac) -> Result<Airtime, Error> {
        Ok(self.owners[self.owner_index(id)?].airtime[ac.index()])
    }

    /// All original selected queues and physical/private TX attempts
    /// have joined. CPU-owned queued packets may survive a same-boot
    /// recovery, including packets with zero airtime estimate.
    #[must_use = "do not resume a radio with outstanding TX ownership"]
    pub fn recovery_joined(&self) -> bool {
        self.total == 0
            && self.active.iter().all(|ac| ac.pending == 0)
            && self
                .queues
                .iter()
                .all(|queue| !queue.selected && queue.outstanding == 0)
            && self
                .packets
                .iter()
                .all(|packet| !matches!(packet.state, PacketState::Flight(_)))
    }

    /// Device-wide outstanding AQL estimate.
    #[must_use = "read the device airtime debt"]
    pub const fn total_pending_us(&self) -> u64 {
        self.total
    }

    /// Outstanding estimate for an access category.
    #[must_use = "read the access-category airtime debt"]
    pub const fn ac_pending_us(&self, ac: Ac) -> u64 {
        self.active[ac.index()].pending
    }

    fn detach(&mut self, index: usize, ac: Ac) {
        let queue = &mut self.queues[index];
        if !queue.active {
            return;
        }
        let previous = queue.previous.take();
        let next = queue.next.take();
        queue.active = false;
        let list = &mut self.active[ac.index()];
        if let Some(previous) = previous {
            self.queues[previous].next = next;
        } else {
            list.first = next;
        }
        if let Some(next) = next {
            self.queues[next].previous = previous;
        } else {
            list.last = previous;
        }
        list.count -= 1;
    }

    fn attach(&mut self, index: usize, ac: Ac) {
        let queue = &mut self.queues[index];
        if queue.active {
            return;
        }
        let list = &mut self.active[ac.index()];
        queue.active = true;
        queue.previous = list.last;
        if let Some(old) = list.last {
            self.queues[old].next = Some(index);
        } else {
            list.first = Some(index);
        }
        list.last = Some(index);
        list.count += 1;
    }

    fn schedule(&mut self, index: usize, now: u64) -> Result<(), Error> {
        let (owner, ac) = self.domain(index)?;
        let queue = &self.queues[index];
        if queue.active
            || queue.selected
            || queue.closing
            || queue.stops != 0
            || self.owners[owner].pause.is_some()
            || self.active[ac.index()].stops & StopReason::Flush as u8 != 0
        {
            return Ok(());
        }
        // Retain debt in the owner, not an empty active TXQ. A peer can
        // repay it when actual demand returns. Every active FIFO rotates.
        if queue.first.is_some() {
            let peer = &mut self.owners[owner];
            if peer.kind == OwnerKind::Peer {
                peer.airtime[ac.index()].last_active = Some(now);
            }
            self.attach(index, ac);
        }
        Ok(())
    }

    fn stop_mask(&self, index: usize) -> u8 {
        let queue = &self.queues[index];
        queue.stops
            | queue.ac.map_or(0, |ac| self.active[ac.index()].stops)
            | if queue
                .key
                .is_some_and(|key| self.owners[key.owner.0.index].pause.is_some())
            {
                peer_pause::PAUSED
            } else {
                0
            }
    }

    fn admission_closed(&self, index: usize) -> bool {
        self.queues[index].closing
            || self.stop_mask(index) & (StopReason::Flush as u8 | peer_pause::PAUSED) != 0
    }

    /// Keep a control credit in multi-packet arenas. A single-packet radio
    /// must still be able to send ordinary data.
    pub(crate) fn last_packet_slot(&self) -> bool {
        self.packets.len() > 1
            && self
                .free
                .is_some_and(|slot| self.packets[slot].next.is_none())
    }

    /// Enqueue an original packet. No allocation on the hot path.
    /// A stopped queue may retain packets, but flush and close block admission.
    ///
    /// # Errors
    /// Returns packet ownership on stale/closed queue or exhausted storage.
    pub fn enqueue(&mut self, id: QueueId, packet: P, now: u64) -> Result<(), Rejected<P>> {
        let Ok(index) = self.queue_index(id) else {
            return Err(Rejected {
                reason: Error::Stale,
                packet,
            });
        };
        if self.admission_closed(index) {
            return Err(Rejected {
                reason: Error::Stopped,
                packet,
            });
        }
        let Some(slot) = self.free else {
            return Err(Rejected {
                reason: Error::Full,
                packet,
            });
        };
        let Ok(order) = self.identity(slot) else {
            return Err(Rejected {
                reason: Error::Exhausted,
                packet,
            });
        };
        self.free = self.packets[slot].next.take();
        self.packets[slot].order = order.serial.get();
        self.packets[slot].state = PacketState::Queued(packet);
        let queue = &mut self.queues[index];
        if let Some(last) = queue.last {
            self.packets[last].next = Some(slot);
        } else {
            queue.first = Some(slot);
        }
        queue.last = Some(slot);
        queue.queued += 1;
        // An existing queue always has a live owner and AC.
        let _scheduled = self.schedule(index, now);
        Ok(())
    }

    /// Stop or wake an independent queue reason. Outstanding packets retain
    /// their exact credits. A selected queue must still be returned.
    ///
    /// # Errors
    /// Stale if the queue no longer exists; Busy if a flush is not drained.
    pub fn stop_queue(
        &mut self,
        id: QueueId,
        reason: StopReason,
        stop: bool,
        now: u64,
    ) -> Result<(), Error> {
        let index = self.queue_index(id)?;
        let (_, ac) = self.domain(index)?;
        if stop {
            self.queues[index].stops |= reason as u8;
            self.detach(index, ac);
        } else {
            let queue = &self.queues[index];
            if reason == StopReason::Flush
                && queue.stops & reason as u8 != 0
                && (queue.queued != 0 || queue.outstanding != 0 || queue.selected)
            {
                return Err(Error::Busy);
            }
            self.queues[index].stops &= !(reason as u8);
            self.schedule(index, now)?;
        }
        Ok(())
    }

    /// Stop/wake an entire hardware AC. Ordinary stops preserve active order;
    /// flush closes admission and detaches queues until all owners drain.
    ///
    /// # Errors
    /// Busy if clearing a flush before the entire AC is drained.
    pub fn stop_ac(&mut self, ac: Ac, reason: StopReason, stop: bool) -> Result<(), Error> {
        let index = ac.index();
        if stop {
            self.active[index].stops |= reason as u8;
            self.active[index].enabled = false;
            if reason == StopReason::Flush {
                while let Some(queue) = self.active[index].first {
                    self.detach(queue, ac);
                }
            }
        } else {
            if reason == StopReason::Flush
                && self.active[index].stops & reason as u8 != 0
                && self.queues.iter().any(|queue| {
                    queue.ac == Some(ac)
                        && (queue.queued != 0 || queue.outstanding != 0 || queue.selected)
                })
            {
                return Err(Error::Busy);
            }
            self.active[index].stops &= !(reason as u8);
        }
        Ok(())
    }

    /// Begin a driver scheduling round; false means device AQL or stop
    /// reasons prevent dequeue. Round wrap clears old selection markers.
    pub fn start_round(&mut self, ac: Ac) -> bool {
        let list = &mut self.active[ac.index()];
        list.enabled = list.stops == 0
            && list.count != 0
            && (!self.policy.aql
                || list.pending < self.policy.limits[ac.index()].ac_limit(list.count));
        if list.enabled {
            if list.credit_epoch == 0 {
                list.credit_epoch = 1;
            }
            list.round = list.round.wrapping_add(1);
            if list.round == 0 {
                list.round = 1;
                for queue in &mut *self.queues {
                    if queue.ac == Some(ac) {
                        queue.visit = RoundVisit::Unvisited;
                    }
                }
            }
        }
        list.enabled
    }

    fn aql_allowed(&self, index: usize, owner: usize, ac: Ac) -> bool {
        let peer = &self.owners[owner];
        !self.policy.aql
            || peer.kind == OwnerKind::Interface
            || self.queues[index]
                .key
                .is_some_and(|key| key.traffic == Traffic::Management)
            || peer.limits.unwrap_or(self.policy.limits)[ac.index()].allows(
                peer.airtime[ac.index()].pending_us,
                self.total,
                self.policy.threshold,
            )
    }

    /// Select a queue using per-peer/AC weighted airtime credits. Each
    /// eligible peer receives at most one quantum per credit epoch, even
    /// when several of its physical link/TID queues are active. A credit
    /// epoch is independent of the driver's bounded service round.
    ///
    /// # Errors
    /// Stale if internal queue/owner storage is inconsistent.
    pub fn next_queue(&mut self, ac: Ac) -> Result<Selection, Error> {
        match self.scan_round(ac)? {
            RoundScan::Selected(selection) => Ok(selection),
            RoundScan::DebtOnly(rounds) => {
                self.advance_debt(ac, rounds)?;
                // No readiness or accounting can change during this
                // serialized operation. At least one eligible peer can
                // now repay its remaining debt with the next quantum.
                match self.scan_round(ac)? {
                    RoundScan::Selected(selection) => Ok(selection),
                    RoundScan::DebtOnly(_) => Err(Error::Stale),
                }
            }
        }
    }

    fn scan_round(&mut self, ac: Ac) -> Result<RoundScan, Error> {
        let list = self.active[ac.index()];
        if !list.enabled || list.stops != 0 {
            return Ok(RoundScan::Selected(Selection::Blocked));
        }
        let mut candidate = None;
        let mut debt = false;
        let mut round_blocked = false;
        let mut all_debt_rounds = Some(u64::MAX);
        let mut current = list.first;
        for _ in 0..list.count {
            let Some(index) = current else {
                break;
            };
            let (owner, _) = self.domain(index)?;
            let queue = &self.queues[index];
            current = queue.next;
            if queue.first.is_none() {
                self.detach(index, ac);
                continue;
            }
            let served = queue.visit.visited_in(list.round);
            // A yielded head that admitted no packet was externally
            // rejected, so it must not prevent other peers repaying debt.
            if !self.aql_allowed(index, owner, ac) || queue.visit.declined_in(list.round) {
                continue;
            }
            let (deficit, credit_demand) = self.peer_credit(owner, ac, list.credit_epoch);
            // Positive unused credit on an unmetered peer cannot keep
            // indebted measured peers in an empty virtual round.
            if let Some(rounds) = all_debt_rounds {
                if deficit < 0 {
                    all_debt_rounds = Some(rounds.min(self.debt_rounds(owner, ac)));
                } else if credit_demand {
                    all_debt_rounds = None;
                }
            }
            if served {
                // A serviced, metered peer with remaining credit must have
                // the opportunity to consume it in the next driver round.
                round_blocked |= credit_demand && deficit >= 0;
            } else if deficit < 0 {
                debt = true;
            } else {
                let (index, owner) = *candidate.get_or_insert((index, owner));
                if credit_demand {
                    return self.select_queue(index, owner, ac).map(RoundScan::Selected);
                }
            }
        }
        // A ready but unmetered peer/interface is not evidence that the
        // remaining metered peers can consume their credit. It must not
        // freeze the credit clock. Preserve oldest FIFO service order.
        if debt && !round_blocked {
            if let Some(rounds) = all_debt_rounds {
                return Ok(RoundScan::DebtOnly(rounds));
            }
            self.advance_credit_epoch(ac);
        }
        if let Some((index, owner)) = candidate {
            return self.select_queue(index, owner, ac).map(RoundScan::Selected);
        }
        Ok(RoundScan::Selected(if debt && !round_blocked {
            Selection::Retry
        } else {
            Selection::Blocked
        }))
    }

    /// The exact unsigned debt can exceed `i64::MAX` when a negative
    /// deficit also has pending estimates. Match `effective_deficit`'s
    /// pending clamp without losing distance through signed saturation.
    fn debt_rounds(&self, owner: usize, ac: Ac) -> u64 {
        let peer = &self.owners[owner];
        let airtime = peer.airtime[ac.index()];
        let pending = airtime.pending_us.min(i64::MAX.unsigned_abs());
        let debt = if airtime.deficit_us < 0 {
            pending + airtime.deficit_us.unsigned_abs()
        } else {
            pending.saturating_sub(airtime.deficit_us.unsigned_abs())
        };
        debt.div_ceil(u64::from(peer.weight))
    }

    /// All eligible peers with credit demand are indebted. Advance through
    /// the empty virtual rounds together, not one driver wakeup per quantum.
    /// Leave the last quantum to the normal selection scan so FIFO
    /// order and the early-selection credit semantics are preserved.
    fn advance_debt(&mut self, ac: Ac, rounds: u64) -> Result<(), Error> {
        if rounds > 1 {
            self.advance_credit_epoch(ac);
            let list = self.active[ac.index()];
            let mut current = list.first;
            for _ in 0..list.count {
                let Some(index) = current else {
                    break;
                };
                current = self.queues[index].next;
                let (owner, _) = self.domain(index)?;
                if self.queues[index].visit.declined_in(list.round)
                    || !self.aql_allowed(index, owner, ac)
                {
                    continue;
                }
                let peer = &mut self.owners[owner];
                let airtime = &mut peer.airtime[ac.index()];
                let credit = &mut peer.credit[ac.index()];
                if peer.kind != OwnerKind::Peer
                    || airtime.effective_deficit() >= 0
                    || credit.replenished_epoch == list.credit_epoch
                {
                    continue;
                }
                credit.replenished_epoch = list.credit_epoch;
                let extra = (rounds - 1).saturating_mul(u64::from(peer.weight));
                airtime.deficit_us = airtime.deficit_us.saturating_add_unsigned(extra);
            }
        }
        self.advance_credit_epoch(ac);
        Ok(())
    }

    fn peer_credit(&mut self, owner: usize, ac: Ac, epoch: u64) -> (i64, bool) {
        let peer = &mut self.owners[owner];
        if peer.kind != OwnerKind::Peer {
            return (0, false);
        }
        let airtime = &mut peer.airtime[ac.index()];
        let credit = &mut peer.credit[ac.index()];
        let mut deficit = airtime.effective_deficit();
        let granted = deficit < 0 && credit.replenished_epoch != epoch;
        if granted {
            credit.replenished_epoch = epoch;
            airtime.deficit_us = airtime.deficit_us.saturating_add(i64::from(peer.weight));
            deficit = airtime.effective_deficit();
        }
        // Give every newly eligible peer a service opportunity. A peer
        // that made no measured progress and has no pending estimate
        // after that opportunity cannot hold the next credit epoch.
        let credit_demand = granted
            || credit.selected_epoch != epoch
            || credit.charged_since_selection
            || airtime.pending_us != 0
            || (credit.outstanding != 0 && credit.last_tx_metered);
        (deficit, credit_demand)
    }

    fn select_queue(&mut self, index: usize, owner: usize, ac: Ac) -> Result<Selection, Error> {
        self.detach(index, ac);
        let list = self.active[ac.index()];
        let credit = &mut self.owners[owner].credit[ac.index()];
        credit.selected_epoch = list.credit_epoch;
        credit.charged_since_selection = false;
        let queue = &mut self.queues[index];
        queue.visit = RoundVisit::Selected(list.round);
        queue.selected = true;
        Ok(Selection::Ready(queue.id.ok_or(Error::Stale)?))
    }

    fn advance_credit_epoch(&mut self, ac: Ac) {
        let epoch = &mut self.active[ac.index()].credit_epoch;
        *epoch = epoch.wrapping_add(1);
        if *epoch == 0 {
            *epoch = 1;
            for owner in &mut *self.owners {
                owner.credit[ac.index()].replenished_epoch = 0;
                owner.credit[ac.index()].selected_epoch = 0;
            }
        }
    }

    /// Return a selected queue after a driver burst or declined head.
    /// A queued FIFO rejoins the tail; no receipt or credit is changed.
    ///
    /// # Errors
    /// Stale or Busy if this queue is not currently selected.
    pub fn return_queue(&mut self, id: QueueId, now: u64) -> Result<(), Error> {
        let index = self.queue_index(id)?;
        if !self.queues[index].selected {
            return Err(Error::Busy);
        }
        self.queues[index].selected = false;
        self.schedule(index, now)
    }

    fn unlink_first(&mut self, index: usize) -> Result<usize, Error> {
        let queue = &mut self.queues[index];
        let slot = queue.first.ok_or(Error::Empty)?;
        queue.first = self.packets[slot].next.take();
        if queue.first.is_none() {
            queue.last = None;
        }
        queue.queued -= 1;
        Ok(slot)
    }

    fn release_slot(&mut self, slot: usize) {
        self.packets[slot].state = PacketState::Free;
        self.packets[slot].order = 0;
        self.packets[slot].next = self.free;
        self.free = Some(slot);
    }

    fn charge(&mut self, owner: usize, ac: Ac, estimate: u16) {
        self.owners[owner].credit[ac.index()].outstanding += 1;
        let estimate = u64::from(estimate);
        self.owners[owner].airtime[ac.index()].pending_us += estimate;
        self.active[ac.index()].pending += estimate;
        self.total += estimate;
    }

    fn uncharge(&mut self, owner: usize, ac: Ac, estimate: u16) {
        self.owners[owner].credit[ac.index()].outstanding -= 1;
        let estimate = u64::from(estimate);
        self.owners[owner].airtime[ac.index()].pending_us -= estimate;
        self.active[ac.index()].pending -= estimate;
        self.total -= estimate;
    }

    /// Reserve the head packet of a selected queue. Estimate only after AQL
    /// admits the queue. The receipt is bound to the exact queue incarnation.
    ///
    /// # Errors
    /// Stale, stopped, not selected, empty, AQL-blocked or identity exhausted.
    pub fn reserve(
        &mut self,
        id: QueueId,
        estimate: impl FnOnce(&P) -> u32,
    ) -> Result<Dispatch<P>, Error> {
        let index = self.queue_index(id)?;
        let (owner, ac) = self.domain(index)?;
        let queue = &self.queues[index];
        if queue.closing || self.stop_mask(index) != 0 {
            return Err(Error::Stopped);
        }
        if !queue.selected {
            return Err(Error::Busy);
        }
        if !self.aql_allowed(index, owner, ac) {
            return Err(Error::Airtime);
        }
        let slot = queue.first.ok_or(Error::Empty)?;
        let PacketState::Queued(packet) = &self.packets[slot].state else {
            return Err(Error::Stale);
        };
        let estimate = if self.policy.aql && self.owners[owner].kind == OwnerKind::Peer {
            estimate_us(estimate(packet))
        } else {
            0
        };
        let ticket = Ticket(self.identity(slot)?);
        self.unlink_first(index)?;
        let flight = Flight {
            ticket,
            queue: id,
            estimate,
            phase: FlightPhase::Reserved,
            attempt: 0,
            sequence: None,
        };
        let PacketState::Queued(packet) =
            core::mem::replace(&mut self.packets[slot].state, PacketState::Flight(flight))
        else {
            return Err(Error::Stale);
        };
        self.queues[index].outstanding += 1;
        self.queues[index].visit.note_reservation();
        self.charge(owner, ac, estimate);
        Ok(Dispatch { packet, ticket })
    }

    fn flight(&self, ticket: Ticket, phase: FlightPhase) -> Result<Flight, Error> {
        let Some(slot) = self.packets.get(ticket.0.index) else {
            return Err(Error::Stale);
        };
        match slot.state {
            PacketState::Flight(flight) if flight.ticket == ticket => {
                if flight.phase == phase {
                    Ok(flight)
                } else {
                    Err(Error::Busy)
                }
            }
            _ => Err(Error::Stale),
        }
    }

    fn armed_flight(&self, receipt: Receipt) -> Result<Flight, Error> {
        let flight = self.flight(receipt.ticket, FlightPhase::Armed)?;
        if flight.attempt != receipt.attempt.get() {
            return Err(Error::Stale);
        }
        Ok(flight)
    }

    pub(crate) fn fenced_sequence(
        &self,
        domain: BaDomain,
        evidence: SequenceEvidence,
    ) -> Result<wireless_ieee80211::sequence::Sequence, Error> {
        let owner = self.owner_index(domain.owner)?;
        self.owners[owner].sequences[usize::from(domain.tid.get())]
            .resolve(evidence)
            .ok_or(Error::Invalid)
    }

    fn check_flight_gate(&self, flight: Flight) -> Result<QueueKey, Error> {
        let index = self.queue_index(flight.queue)?;
        let queue = &self.queues[index];
        if queue.closing || self.stop_mask(index) != 0 {
            return Err(Error::Stopped);
        }
        queue.key.ok_or(Error::Stale)
    }

    pub(crate) fn sequence_assignment(&self, ticket: Ticket) -> Result<SequenceAssignment, Error> {
        let flight = self.flight(ticket, FlightPhase::Reserved)?;
        let key = self.key(flight.queue)?;
        let Some(tid) = key.traffic.tid() else {
            return Ok(SequenceAssignment::Other);
        };
        let owner = self.owner_index(key.owner)?;
        match self.owners[owner].sequences[usize::from(tid.get())] {
            sequence::State::Device => Ok(SequenceAssignment::Device),
            sequence::State::Host(_) => flight
                .sequence
                .map(|lease| SequenceAssignment::Host(lease.range))
                .ok_or(Error::Busy),
        }
    }

    /// Prepare the next publication attempt for the original reservation.
    ///
    /// The receipt may be embedded in immutable DMA metadata before staging.
    /// This does not arm it, authorize a later producer update, or change
    /// queue ownership. Repeated preparation of the same unarmed attempt
    /// returns the same receipt. After definite rollback, prepare a new one.
    /// # Errors
    /// Stale, already armed, attempt exhaustion or admission stopped.
    pub fn prepare_publication(&self, ticket: Ticket) -> Result<Receipt, Error> {
        let flight = self.flight(ticket, FlightPhase::Reserved)?;
        let attempt = flight
            .attempt
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.check_flight_gate(flight)?;
        self.sequence_assignment(ticket)?;
        Ok(Receipt { ticket, attempt })
    }

    /// Check that the exact staged publication is still eligible. This is
    /// a snapshot, not permission to publish: the caller must still arm
    /// under the same serialization domain as the producer update.
    /// # Errors
    /// Stale, already armed, attempt exhaustion or admission stopped.
    pub fn validate_publication(&self, receipt: Receipt) -> Result<(), Error> {
        if self.prepare_publication(receipt.ticket)? != receipt {
            return Err(Error::Stale);
        }
        Ok(())
    }

    /// Arm the exact original packet's prepared receipt before a hardware
    /// producer can become visible. A multi-descriptor skb has one receipt,
    /// not one per segment.
    /// # Errors
    /// Stale, already armed, attempt exhaustion or admission stopped.
    pub fn arm(&mut self, receipt: Receipt) -> Result<(), Error> {
        self.validate_publication(receipt)?;
        let flight = self.flight(receipt.ticket, FlightPhase::Reserved)?;
        self.packets[receipt.ticket.0.index].state = PacketState::Flight(Flight {
            phase: FlightPhase::Armed,
            attempt: receipt.attempt.get(),
            ..flight
        });
        Ok(())
    }

    /// Arm a complete physical publication batch under one scheduler lock.
    ///
    /// The caller supplies one prepared receipt per original packet (not per
    /// descriptor). Nothing may become visible until the whole batch has
    /// been armed. On any failure, including repeated reservations, all
    /// temporary phase changes are undone. No attempts were committed, so
    /// the original prepared receipts, owners, reserved capacity, FIFO order
    /// and AQL charges remain unchanged. Runtime is linear and allocation-free.
    /// # Errors
    /// First invalid, duplicate, stale or stopped publication in the batch.
    pub fn arm_batch(&mut self, receipts: &[Receipt]) -> Result<(), Error> {
        self.arm_batch_by(receipts, |receipt| *receipt)
    }

    /// Arm immutable physical metadata without a second receipt array.
    pub(crate) fn arm_batch_by<R>(
        &mut self,
        items: &[R],
        receipt_of: impl Fn(&R) -> Receipt,
    ) -> Result<(), Error> {
        for (index, item) in items.iter().enumerate() {
            let receipt = receipt_of(item);
            if let Err(error) = self.validate_publication(receipt) {
                // All entries in this prefix are distinct and were marked
                // by this call. No caller can observe its temporary phases.
                for item in &items[..index] {
                    let armed = receipt_of(item);
                    if let PacketState::Flight(flight) =
                        &mut self.packets[armed.ticket.0.index].state
                    {
                        flight.phase = FlightPhase::Reserved;
                    }
                }
                return Err(error);
            }
            if let PacketState::Flight(flight) = &mut self.packets[receipt.ticket.0.index].state {
                flight.phase = FlightPhase::Armed;
            }
        }
        // Every entry is validated, marked, and still uniquely owned by
        // this serialization domain. Commit the attempts only now.
        for item in items {
            let receipt = receipt_of(item);
            if let PacketState::Flight(flight) = &mut self.packets[receipt.ticket.0.index].state {
                flight.attempt = receipt.attempt.get();
            }
        }
        Ok(())
    }

    /// Undo arming only after the driver proves no descriptor for this
    /// packet was ever visible and joins all deferred publication work.
    /// Retain the original packet and its pending credit; cancel or prepare
    /// a new receipt separately. The old receipt can never be rearmed. For ambiguous publication keep the receipt armed until
    /// terminal evidence or a proven device fence.
    ///
    /// # Errors
    /// Stale or not armed; state and airtime remain unchanged.
    pub fn rollback_unpublished(&mut self, receipt: Receipt) -> Result<Ticket, Error> {
        let flight = self.armed_flight(receipt)?;
        self.packets[receipt.ticket.0.index].state = PacketState::Flight(Flight {
            phase: FlightPhase::Reserved,
            ..flight
        });
        Ok(receipt.ticket)
    }

    fn retire_flight(&mut self, flight: Flight) -> Result<usize, Error> {
        let index = self.queue_index(flight.queue)?;
        let (owner, ac) = self.domain(index)?;
        self.retire_sequence(owner, index, flight)?;
        self.uncharge(owner, ac, flight.estimate);
        self.queues[index].outstanding -= 1;
        Ok(index)
    }

    fn restore_order(&mut self, index: usize, slot: usize) {
        let queue = &mut self.queues[index];
        let order = self.packets[slot].order;
        let mut previous = None;
        let mut next = queue.first;
        while let Some(current) = next {
            if self.packets[current].order > order {
                break;
            }
            previous = next;
            next = self.packets[current].next;
        }
        self.packets[slot].next = next;
        if let Some(previous) = previous {
            self.packets[previous].next = Some(slot);
        } else {
            queue.first = Some(slot);
        }
        if next.is_none() {
            queue.last = Some(slot);
        }
        queue.queued += 1;
    }

    /// Cancel an unarmed reservation, optionally restoring its FIFO position.
    /// Pass the exact original packet returned by the physical staging owner.
    /// A closing or flushing queue returns the packet instead of resurrecting it.
    ///
    /// # Errors
    /// Returns the packet intact if the receipt is stale or remains armed.
    pub fn cancel(
        &mut self,
        ticket: Ticket,
        packet: P,
        how: Cancel,
        now: u64,
    ) -> Result<Option<P>, Rejected<P>> {
        let flight = match self.flight(ticket, FlightPhase::Reserved) {
            Ok(flight) => flight,
            Err(reason) => return Err(Rejected { reason, packet }),
        };
        let index = match self.retire_flight(flight) {
            Ok(index) => index,
            Err(reason) => return Err(Rejected { reason, packet }),
        };
        let slot = ticket.0.index;
        if how == Cancel::Requeue && !self.admission_closed(index) {
            self.packets[slot].state = PacketState::Queued(packet);
            self.restore_order(index, slot);
            let _scheduled = self.schedule(index, now);
            Ok(None)
        } else {
            self.release_slot(slot);
            Ok(Some(packet))
        }
    }

    /// Record measured airtime without changing pending estimates.
    ///
    /// # Errors
    /// Stale if the owner no longer exists.
    pub fn record_airtime(
        &mut self,
        id: OwnerId,
        ac: Ac,
        tx_us: u32,
        rx_us: u32,
        now: u64,
    ) -> Result<(), Error> {
        let owner = self.owner_index(id)?;
        let airtime = &mut self.owners[owner].airtime[ac.index()];
        airtime.tx_us = airtime.tx_us.saturating_add(u64::from(tx_us));
        airtime.rx_us = airtime.rx_us.saturating_add(u64::from(rx_us));
        if airtime.active(now, self.policy.active_us) {
            let charged = i64::from(if self.policy.tx_airtime { tx_us } else { 0 })
                + i64::from(if self.policy.rx_airtime { rx_us } else { 0 });
            airtime.deficit_us = airtime.deficit_us.saturating_sub(charged);
            if charged > 0 {
                self.owners[owner].credit[ac.index()].charged_since_selection = true;
            }
        }
        Ok(())
    }

    /// Discharge one armed receipt only after final terminal retirement of
    /// the original packet (or a proven physical fence). The caller already
    /// owns its unmapped packet and releases it outside scheduler locks.
    /// Descriptor consumption, individual TSO segment retirement and
    /// nonterminal status must not invoke this operation.
    ///
    /// # Errors
    /// Stale or not armed; no packet ownership or credit is changed.
    pub fn complete(
        &mut self,
        receipt: Receipt,
        outcome: Completion,
        now: u64,
    ) -> Result<(), Error> {
        let flight = self.armed_flight(receipt)?;
        let index = self.retire_flight(flight)?;
        self.release_slot(receipt.ticket.0.index);
        let (owner, ac) = self.domain(index)?;
        self.owners[owner].credit[ac.index()].last_tx_metered =
            self.policy.tx_airtime && matches!(outcome, Completion::Measured(tx_us) if tx_us != 0);
        if let Completion::Measured(tx_us) = outcome
            && let Some(key) = self.queues[index].key
        {
            let _recorded = self.record_airtime(key.owner, ac, tx_us, 0, now);
        }
        Ok(())
    }

    /// Discharge the exact original physical owner after a proven fence.
    ///
    /// The physical queue can contain both armed packets and private staged
    /// packets, including a batch rolled back before the doorbell. The
    /// caller must have joined every producer, fenced hardware and recovered
    /// the original packet. This does not imply transmission or ACK.
    ///
    /// # Errors
    /// Stale receipt or reservation, including an older armed attempt.
    pub fn discard_after_fence(&mut self, receipt: Receipt) -> Result<(), Error> {
        self.discard_attempt(receipt, true)
    }

    /// Discharge a returned, never-visible physical owner.
    ///
    /// The caller already owns its unmapped packet after a definite
    /// staging failure or cancellation. An armed/ambiguous attempt
    /// requires actual terminal completion or the separate fence path.
    ///
    /// # Errors
    /// Stale receipt or still armed reservation.
    pub fn discard_unpublished(&mut self, receipt: Receipt) -> Result<(), Error> {
        self.discard_attempt(receipt, false)
    }

    fn discard_attempt(&mut self, receipt: Receipt, fenced: bool) -> Result<(), Error> {
        let slot = self
            .packets
            .get(receipt.ticket.0.index)
            .ok_or(Error::Stale)?;
        let PacketState::Flight(flight) = slot.state else {
            return Err(Error::Stale);
        };
        if flight.ticket != receipt.ticket {
            return Err(Error::Stale);
        }
        let attempt = receipt.attempt.get();
        let valid = match flight.phase {
            FlightPhase::Armed if fenced => flight.attempt == attempt,
            FlightPhase::Armed => return Err(Error::Busy),
            FlightPhase::Reserved => {
                // A definite rollback retains the original physical owner
                // with its previous attempt until the driver returns it.
                flight.attempt == attempt || flight.attempt.checked_add(1) == Some(attempt)
            }
        };
        if !valid {
            return Err(Error::Stale);
        }
        self.retire_flight(flight)?;
        self.release_slot(receipt.ticket.0.index);
        Ok(())
    }

    /// Permanently close queue admission; retained packets can be drained.
    ///
    /// # Errors
    /// Stale if the queue no longer exists.
    pub fn close_queue(&mut self, id: QueueId) -> Result<(), Error> {
        let index = self.queue_index(id)?;
        let (_, ac) = self.domain(index)?;
        self.queues[index].closing = true;
        self.detach(index, ac);
        Ok(())
    }

    /// Permanently close station/interface admission and all its link queues.
    ///
    /// # Errors
    /// Stale if the owner no longer exists.
    pub fn close_owner(&mut self, id: OwnerId) -> Result<(), Error> {
        let owner = self.owner_index(id)?;
        self.owners[owner].closing = true;
        for index in 0..self.queues.len() {
            if self.queues[index].key.is_some_and(|key| key.owner == id)
                && let Some(queue) = self.queues[index].id
            {
                self.close_queue(queue)?;
            }
        }
        Ok(())
    }

    /// Drain one software-owned packet from a stopped or closed queue.
    /// The caller handles packet disposal outside its scheduler lock.
    ///
    /// # Errors
    /// Stale or Busy if the queue is not stopped or closing.
    pub fn drain(&mut self, id: QueueId) -> Result<Option<P>, Error> {
        let index = self.queue_index(id)?;
        let queue = &self.queues[index];
        if !queue.closing && self.stop_mask(index) == 0 {
            return Err(Error::Busy);
        }
        if queue.first.is_none() {
            return Ok(None);
        }
        let slot = self.unlink_first(index)?;
        let PacketState::Queued(packet) =
            core::mem::replace(&mut self.packets[slot].state, PacketState::Free)
        else {
            return Err(Error::Stale);
        };
        self.release_slot(slot);
        Ok(Some(packet))
    }

    /// Retire an exactly closed queue after all packet and selection owners drain.
    ///
    /// # Errors
    /// Stale or Busy if the queue is not fully drained.
    pub fn retire_queue(&mut self, id: QueueId) -> Result<(), Error> {
        let index = self.queue_index(id)?;
        let queue = &self.queues[index];
        if !queue.closing || queue.selected || queue.queued != 0 || queue.outstanding != 0 {
            return Err(Error::Busy);
        }
        self.queues[index] = QueueSlot::default();
        Ok(())
    }

    /// Retire a closed owner only after all of its queues have retired.
    ///
    /// # Errors
    /// Stale or Busy if the owner is not fully drained.
    pub fn retire_owner(&mut self, id: OwnerId) -> Result<(), Error> {
        let index = self.owner_index(id)?;
        if !self.owners[index].closing
            || self.owners[index]
                .sequences
                .iter()
                .any(|state| !state.drained())
            || self.owners[index].ba.iter().flatten().any(|ba| {
                ba.session.disposition(false) != TxDisposition::Closed || ba.delba.is_some()
            })
            || self
                .queues
                .iter()
                .any(|queue| queue.key.is_some_and(|key| key.owner == id))
        {
            return Err(Error::Busy);
        }
        self.owners[index] = OwnerSlot::default();
        Ok(())
    }
}
