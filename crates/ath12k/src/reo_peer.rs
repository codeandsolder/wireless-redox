// SPDX-License-Identifier: GPL-2.0-only
//! One contiguous REO allocation per single-link peer.
//!
//! Each of the 17 queue references has its own retirement identity,
//! but the underlying DMA storage is released only after every queue
//! has completed deletion and all cache-line invalidations.

use core::{mem::ManuallyDrop, num::NonZeroU64};

use crate::{
    htt::umac_recovery::{Setup, Stage, StagePermit},
    peer::{LinkId, Registry, Resolved},
    platform_lifecycle::Quiesced,
    reo::{self, Allocation, AllocationId, Queue, Reference, State, Tid},
    reo_descriptor::{Initial, LINE_BYTES, QOS_BYTES},
    reo_lookup,
    srng::{Slot, SourceIo},
    srng_hw::DmaRegion,
    transport::BootIdentity,
};

/// All `QoS` queues and the separate non-QoS queue.
pub const COUNT: usize = 17;
/// Complete contiguous DMA extent; every descriptor starts on a cache line.
pub const BYTES: u32 = 16 * QOS_BYTES + LINE_BYTES;
const ALL: u32 = (1 << COUNT) - 1;

/// Error in peer arena preparation or ownership transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Storage, region, or queue-reference geometry is invalid.
    Geometry,
    /// Firmware peer is no longer the original mapped incarnation.
    Peer,
    /// Allocation identities would wrap.
    Serial,
    /// The arena is closed, faulted or in an incompatible phase.
    State,
    /// The original published reference was absent or replaced.
    Reference,
    /// Original command ticket is not owned by this arena.
    Completion(reo::Error),
}

/// Failure of a reference publication or removal.
#[derive(Debug)]
pub enum Failure<E> {
    /// No backend operation occurred.
    State(Error),
    /// Backend failed; the arena is retained until group quiescence.
    Backend(E),
}

/// Exclusive allocation identity generator for one boot's lookup owner.
#[derive(Debug)]
pub struct Serials {
    boot: BootIdentity,
    last: u64,
}

impl Serials {
    /// Start the original device's queue allocation namespace once.
    #[must_use = "retain for every queue allocation in this device boot"]
    pub const fn new(boot: BootIdentity) -> Self {
        Self { boot, last: 0 }
    }
}

/// Byte offset of one descriptor within the complete peer allocation.
#[must_use = "use the same offset for initialization and lookup"]
pub const fn offset(tid: Tid) -> u32 {
    tid.get() as u32 * QOS_BYTES
}

/// Iterate over the complete initial unaggregated peer allocation.
pub fn words() -> impl Iterator<Item = u32> {
    (0..=16)
        .filter_map(Tid::new)
        .flat_map(|tid| Initial::unaggregated(tid).words())
}

#[derive(Debug)]
enum Memory<T> {
    Private(T),
    Exposed(ManuallyDrop<T>),
}

impl<T> Memory<T> {
    fn expose(self) -> Self {
        match self {
            Self::Private(owner) => Self::Exposed(ManuallyDrop::new(owner)),
            exposed @ Self::Exposed(_) => exposed,
        }
    }

    fn reclaim(self) -> T {
        match self {
            Self::Private(owner) => owner,
            Self::Exposed(owner) => ManuallyDrop::into_inner(owner),
        }
    }
}

/// Caller-allocated slot storage, one queue per traffic identifier.
pub type QueueSlot = Option<Queue<()>>;

/// Compact proof of a fully installed, original peer arena. References
/// must still be checked against the live lookup before admitting traffic.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ready {
    peer: Resolved,
    first: Reference,
}

impl Ready {
    /// Verify the original peer and every current hardware queue reference.
    ///
    /// # Errors
    /// The peer changed or any queue no longer belongs to the original arena.
    pub fn validate(
        self,
        registry: &Registry<'_>,
        mut reference: impl FnMut(reo::Peer, Tid) -> Option<Reference>,
    ) -> Result<(), Error> {
        if registry.mapped_link(self.peer.link).ok() != Some(self.peer)
            || registry
                .snapshot(self.peer.link)
                .map_err(|_| Error::Peer)?
                .busy
        {
            return Err(Error::Peer);
        }
        for tid in (0..=16).filter_map(Tid::new) {
            let serial = self
                .first
                .id
                .serial
                .checked_add(u64::from(tid.get()))
                .ok_or(Error::Serial)?;
            let expected = Reference {
                id: AllocationId {
                    boot: self.peer.boot,
                    serial,
                },
                address: self.first.address + u64::from(offset(tid)),
            };
            if reference(reo::Peer::Link(self.peer.peer.peer), tid) != Some(expected) {
                return Err(Error::State);
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct RecoveryCursor {
    setup: Setup,
    peer: Setup,
    serial: NonZeroU64,
    next: usize,
}

impl RecoveryCursor {
    const fn new(permit: &StagePermit) -> Self {
        Self {
            setup: permit.setup(),
            peer: permit.peer(),
            serial: permit.serial(),
            next: 0,
        }
    }

    fn bind(&mut self, permit: &StagePermit) -> Result<(), Error> {
        if self.setup != permit.setup()
            || self.peer != permit.peer()
            || self.serial > permit.serial()
        {
            return Err(Error::Peer);
        }
        if self.serial != permit.serial() {
            if self.next != COUNT {
                return Err(Error::State);
            }
            *self = Self::new(permit);
        }
        Ok(())
    }
}

/// Retain all original queue identities and one DMA allocation.
#[must_use = "retain the arena through every queue's retirement or the original fence"]
#[derive(Debug)]
pub struct Arena<T, S> {
    peer: Resolved,
    memory: Option<Memory<T>>,
    slots: S,
    installed: u32,
    recovery: Option<RecoveryCursor>,
    closing: bool,
    faulted: bool,
}

impl<T, S: AsRef<[QueueSlot]> + AsMut<[QueueSlot]>> Arena<T, S> {
    /// Bind an already initialized, private DMA allocation to the exact
    /// firmware map. Allocation serials are consumed atomically.
    ///
    /// # Errors
    /// Invalid region, storage or peer; the input remains owned by caller.
    pub fn new(
        registry: &Registry<'_>,
        link: LinkId,
        region: DmaRegion,
        serials: &mut Serials,
        input: &mut Option<(T, S)>,
    ) -> Result<Self, Error> {
        let peer = registry.mapped_link(link).map_err(|_| Error::Peer)?;
        let snapshot = registry.snapshot(link).map_err(|_| Error::Peer)?;
        if peer.boot != serials.boot || peer.mld.is_some() || snapshot.busy {
            return Err(Error::Peer);
        }
        let (_, slots) = input.as_mut().ok_or(Error::Geometry)?;
        if peer.peer.peer >= reo_lookup::PEERS
            || region.address() == 0
            || !region.address().is_multiple_of(u64::from(LINE_BYTES))
            || region.bytes() != BYTES
            || slots.as_ref().len() != COUNT
            || slots.as_ref().iter().any(Option::is_some)
        {
            return Err(Error::Geometry);
        }
        let end = serials
            .last
            .checked_add(COUNT as u64)
            .ok_or(Error::Serial)?;
        for (index, slot) in slots.as_mut().iter_mut().enumerate() {
            let allocation = (|| {
                let tid = u8::try_from(index)
                    .ok()
                    .and_then(Tid::new)
                    .ok_or(Error::Geometry)?;
                let serial = NonZeroU64::new(serials.last + u64::from(tid.get()) + 1)
                    .ok_or(Error::Serial)?;
                Allocation::new(
                    AllocationId {
                        boot: peer.boot,
                        serial,
                    },
                    region.address() + u64::from(offset(tid)),
                    Initial::unaggregated(tid).bytes(),
                    reo::Peer::Link(peer.peer.peer),
                    tid,
                )
                .map_err(|_| Error::Geometry)
            })();
            match allocation {
                Ok(allocation) => *slot = Some(Queue::new(allocation, ())),
                Err(error) => {
                    slots.as_mut().fill_with(|| None);
                    return Err(error);
                }
            }
        }
        let (owner, slots) = input.take().ok_or(Error::Geometry)?;
        serials.last = end;
        Ok(Self {
            peer,
            memory: Some(Memory::Private(owner)),
            slots,
            installed: 0,
            recovery: None,
            closing: false,
            faulted: false,
        })
    }

    /// The exact original peer, including station, link and boot generations.
    #[must_use = "associate all queue users with this peer incarnation"]
    pub const fn peer(&self) -> Resolved {
        self.peer
    }

    fn check(&self, registry: &Registry<'_>) -> Result<(), Error> {
        if self.closing || self.faulted {
            return Err(Error::State);
        }
        if registry.mapped_link(self.peer.link).ok() != Some(self.peer)
            || registry
                .snapshot(self.peer.link)
                .map_err(|_| Error::Peer)?
                .busy
        {
            return Err(Error::Peer);
        }
        Ok(())
    }

    /// Publish one original queue. Record DMA exposure before the backend
    /// can modify the table. On uncertain failure, preserve all storage.
    ///
    /// # Errors
    /// Stale peer, invalid state or failed lookup publication.
    pub fn install_next<E>(
        &mut self,
        registry: &Registry<'_>,
        install: impl FnOnce(&Queue<()>) -> Result<(), E>,
    ) -> Result<bool, Failure<E>> {
        self.check(registry).map_err(Failure::State)?;
        let Some((index, queue)) = self
            .slots
            .as_ref()
            .iter()
            .enumerate()
            .find_map(|(i, slot)| (self.installed & (1 << i) == 0).then_some((i, slot.as_ref()?)))
        else {
            return Ok(false);
        };
        self.memory = Some(
            self.memory
                .take()
                .ok_or(Failure::State(Error::State))?
                .expose(),
        );
        self.faulted = true;
        install(queue).map_err(Failure::Backend)?;
        self.installed |= 1 << index;
        self.faulted = false;
        Ok(true)
    }

    /// Capture the original arena's complete installation identity.
    ///
    /// # Errors
    /// The arena is incomplete, closed, faulted or has nonlive queues.
    pub fn witness(&self) -> Result<Ready, Error> {
        if self.closing
            || self.faulted
            || self.installed != ALL
            || self.slots.as_ref().iter().any(|slot| {
                slot.as_ref()
                    .is_none_or(|queue| queue.state() != State::Live)
            })
        {
            return Err(Error::State);
        }
        let first = self
            .slots
            .as_ref()
            .first()
            .and_then(Option::as_ref)
            .ok_or(Error::State)?;
        Ok(Ready {
            peer: self.peer,
            first: Reference::from_allocation(first.allocation()),
        })
    }

    /// Verify every live reference immediately before peer admission.
    ///
    /// # Errors
    /// Stale peer or incomplete/changed hardware lookup ownership.
    pub fn ready(
        &self,
        registry: &Registry<'_>,
        reference: impl FnMut(reo::Peer, Tid) -> Option<Reference>,
    ) -> Result<(), Error> {
        self.witness()?.validate(registry, reference)
    }

    /// Identify an original retained allocation even after lookup admission
    /// closes. A stale completion cannot resolve a replacement peer or TID.
    #[must_use = "route retirement by its exact allocation"]
    pub fn allocation_tid(&self, allocation: reo::AllocationId) -> Option<Tid> {
        self.slots.as_ref().iter().flatten().find_map(|queue| {
            let original = queue.allocation();
            (original.id() == allocation).then_some(original.tid())
        })
    }

    /// Access one installed queue for the original peer's receive and replay
    /// ownership. The caller serializes with admission and key operations.
    #[must_use = "use only the original installed queue"]
    pub fn queue(&self, tid: Tid) -> Option<&Queue<()>> {
        if self.closing || self.faulted || self.installed & (1 << tid.get()) == 0 {
            return None;
        }
        self.slots.as_ref()[usize::from(tid.get())].as_ref()
    }

    /// Borrow an installed queue during an actual serialized key transition.
    pub fn queue_mut(&mut self, tid: Tid) -> Option<&mut Queue<()>> {
        if self.closing || self.faulted || self.installed & (1 << tid.get()) == 0 {
            return None;
        }
        self.slots.as_mut()[usize::from(tid.get())].as_mut()
    }

    /// Close after upper admission and all packet/key users have drained.
    /// Never-published descriptors require no hardware retirement.
    pub fn close(&mut self) {
        self.closing = true;
        for (index, slot) in self.slots.as_mut().iter_mut().enumerate() {
            if self.installed & (1 << index) == 0 {
                *slot = None;
            }
        }
    }

    /// Remove one original reference, after closing upper admission.
    ///
    /// # Errors
    /// Not closed, faulted, or failed lookup removal.
    pub fn detach_next<E>(
        &mut self,
        now_ms: u64,
        unlink: impl FnOnce(Allocation) -> Result<bool, E>,
    ) -> Result<bool, Failure<E>> {
        if !self.closing || self.faulted {
            return Err(Failure::State(Error::State));
        }
        let Some(queue) = self
            .slots
            .as_mut()
            .iter_mut()
            .flatten()
            .find(|queue| queue.can_detach())
        else {
            return Ok(false);
        };
        self.faulted = true;
        queue
            .detach(now_ms, |allocation| {
                if unlink(allocation).map_err(Failure::Backend)? {
                    Ok(())
                } else {
                    Err(Failure::State(Error::Reference))
                }
            })
            .map_err(|error| match error {
                reo::QueueStageError::State(_) => Failure::State(Error::State),
                reo::QueueStageError::Submit(error) => error,
            })?;
        self.faulted = false;
        Ok(true)
    }

    /// Stage and publish the next eligible retirement command on its
    /// original ring. Every successful stage is published before return.
    ///
    /// # Errors
    /// Wrong phase, ring space, encoding or descriptor access failure.
    pub fn advance<B: SourceIo, P: reo::PendingStorage<reo::Ticket>, E>(
        &mut self,
        ring: &mut reo::CommandRing<B, reo::Ticket, P>,
        now_ns: u64,
        mut write: impl FnMut(&mut B, Slot, &[u8; crate::reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<bool, reo::QueueSubmitError<E>> {
        if !self.closing || self.faulted {
            return Err(reo::QueueStageError::State(reo::Error::WrongState));
        }
        ring.refresh().map_err(reo::QueueStageError::State)?;
        for queue in self.slots.as_mut().iter_mut().flatten() {
            if ring.stage_queue(queue, now_ns, &mut write)? {
                ring.publish();
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Find a command whose deadline elapsed and whose exact original
    /// status owner is still published in the actual REO command ring.
    #[must_use = "fault the original boot rather than freeing the queue"]
    pub fn expired(
        &self,
        now_ms: u64,
        timeout_ms: u64,
        mut published: impl FnMut(&reo::Ticket) -> bool,
    ) -> Option<reo::Ticket> {
        self.slots
            .as_ref()
            .iter()
            .flatten()
            .filter_map(Queue::pending)
            .find_map(|(ticket, since_ms)| {
                (now_ms.saturating_sub(since_ms) >= timeout_ms && published(&ticket))
                    .then_some(ticket)
            })
    }

    /// Apply a real correlated completion. Only a fully reclaimed queue
    /// relinquishes its slot; an unsuccessful flush retains the allocation.
    ///
    /// # Errors
    /// Foreign allocation or wrong attempt/state.
    pub fn complete(
        &mut self,
        completion: &reo::Completion<reo::Ticket>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let tid = self
            .allocation_tid(completion.owner.allocation())
            .ok_or(Error::Completion(reo::Error::WrongTicket))?;
        let slot = &mut self.slots.as_mut()[usize::from(tid.get())];
        let queue = slot.as_mut().ok_or(Error::State)?;
        queue
            .apply_completion(completion, now_ms)
            .map_err(Error::Completion)?;
        if queue.state() == State::Reclaimable {
            *slot = None;
        }
        Ok(())
    }

    /// Reconcile an exact drained command without removing its queue
    /// allocation, including a detached queue waiting for retirement.
    /// # Errors
    /// Foreign arena, ticket or recovery stage.
    pub fn abort_for_recovery(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        receipt: &reo::RecoveryAbort<reo::Ticket>,
        now_ms: u64,
    ) -> Result<(), Error> {
        let tid = self
            .allocation_tid(receipt.aborted().owner.allocation())
            .ok_or(Error::Completion(reo::Error::WrongTicket))?;
        let queue = self.slots.as_mut()[usize::from(tid.get())]
            .as_mut()
            .ok_or(Error::State)?;
        queue
            .abort_for_recovery(permit, receipt, now_ms)
            .map_err(Error::Completion)
    }

    /// Restore one original attached `QoS` descriptor during the paired
    /// post-reset-start phase. Detached/retiring queues are not rewritten
    /// or reinstalled, and the vendor's non-QoS queue is left intact.
    /// All ordinary admission must remain closed until the group completes.
    ///
    /// The reference callback checks the original retained lookup slot;
    /// the reset callback receives the actual exposed arena allocation,
    /// not a replacement or numeric peer ID.
    ///
    /// # Errors
    /// Foreign stage, changed peer/reference, outstanding command or
    /// memory failure. An uncertain reset retains and faults the arena.
    pub fn restore_next<E>(
        &mut self,
        permit: &StagePermit,
        registry: &Registry<'_>,
        mut reference: impl FnMut(reo::Peer, Tid) -> Result<Option<Reference>, E>,
        mut reset: impl FnMut(&mut T, Allocation, Option<u16>) -> Result<(), E>,
    ) -> Result<bool, Failure<E>> {
        if permit.setup().boot() != self.peer.boot || permit.stage() != Stage::PostResetStart {
            return Err(Failure::State(Error::Peer));
        }
        if self.faulted {
            return Err(Failure::State(Error::State));
        }
        let cursor = self
            .recovery
            .get_or_insert_with(|| RecoveryCursor::new(permit));
        cursor.bind(permit).map_err(Failure::State)?;
        while cursor.next < COUNT {
            let index = cursor.next;
            if self.installed & (1 << index) == 0 {
                cursor.next += 1;
                continue;
            }
            let Some(queue) = &mut self.slots.as_mut()[index] else {
                if self.closing {
                    cursor.next += 1;
                    continue;
                }
                return Err(Failure::State(Error::State));
            };
            let allocation = queue.allocation();
            let attached = matches!(
                queue.state(),
                State::Live | State::ReplayFaulted | State::BlockAckFaulted
            );
            if queue.pending().is_some() {
                return Err(Failure::State(Error::State));
            }
            let current =
                reference(allocation.peer(), allocation.tid()).map_err(Failure::Backend)?;
            if !attached {
                if !self.closing || current == Some(Reference::from_allocation(allocation)) {
                    return Err(Failure::State(Error::Reference));
                }
                cursor.next += 1;
                continue;
            }
            if registry.mapped_link(self.peer.link).ok() != Some(self.peer)
                || current != Some(Reference::from_allocation(allocation))
            {
                return Err(Failure::State(Error::Reference));
            }
            if allocation.tid() == Tid::NON_QOS {
                cursor.next += 1;
                continue;
            }
            let Some(Memory::Exposed(memory)) = self.memory.as_mut() else {
                return Err(Failure::State(Error::State));
            };
            match queue.restore_tid(permit, |allocation, window| {
                reset(&mut **memory, allocation, window)
            }) {
                Ok(()) => {
                    cursor.next += 1;
                    return Ok(true);
                }
                Err(reo::QueueStageError::State(error)) => {
                    return Err(Failure::State(Error::Completion(error)));
                }
                Err(reo::QueueStageError::Submit(error)) => {
                    self.faulted = true;
                    return Err(Failure::Backend(error));
                }
            }
        }
        Ok(false)
    }

    /// Earliest cache flush or command timeout, in absolute milliseconds.
    /// A closed arena can leave the peer only after every remaining queue
    /// has acknowledged deletion. Its allocation and all original tickets
    /// must stay together until reclamation or physical quiescence.
    #[must_use = "retain the arena and service its original cache commands"]
    pub fn flush_deadline(&self, timeout_ms: u64) -> Option<u64> {
        if !self.closing || self.faulted {
            return None;
        }
        let mut next = None;
        for queue in self.slots.as_ref().iter().flatten() {
            let deadline = match queue.state() {
                State::FlushPending { not_before_ms, .. } => not_before_ms,
                State::InFlight { ticket, since_ms }
                    if matches!(ticket.operation(), reo::Operation::Flush { .. }) =>
                {
                    since_ms.saturating_add(timeout_ms)
                }
                _ => return None,
            };
            next = Some(next.unwrap_or(u64::MAX).min(deadline));
        }
        next
    }

    /// Whether all queue owners are retired without requiring a reset.
    #[must_use = "do not free shared DMA while any queue remains"]
    pub fn drained(&self) -> bool {
        self.closing && !self.faulted && self.slots.as_ref().iter().all(Option::is_none)
    }

    /// Recover the original memory only after all queues have retired.
    pub fn reclaim(&mut self) -> Option<T> {
        if !self.drained() {
            return None;
        }
        self.memory.take().map(Memory::reclaim)
    }

    /// Recover the allocation after actual physical group quiescence.
    ///
    /// # Errors
    /// The fence does not cover the original boot.
    pub fn reclaim_quiesced(&mut self, proof: &Quiesced) -> Result<Option<T>, Error> {
        if !proof.contains(self.peer.boot) {
            return Err(Error::Peer);
        }
        self.closing = true;
        self.faulted = false;
        self.slots.as_mut().fill_with(|| None);
        Ok(self.memory.take().map(Memory::reclaim))
    }
}
