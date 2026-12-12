// SPDX-License-Identifier: GPL-2.0-only
//! WFDMA ring cursor and streaming DMA ownership.
//!
//! CPU-only metadata is separate from coherent descriptors. An exclusive
//! backend binds the validated ring memory and register block. Data TX
//! packet/token ownership must outlive the WFDMA descriptor independently.

use core::mem::ManuallyDrop;

use crate::{
    descriptor::{self, Buffer, RawDescriptor, RxCompletion, TxDescriptor},
    pci::{RingKind, RingMemory},
};

/// Backend bound to one coherent ring and its producer/consumer registers.
pub trait Io {
    /// Backend failure from coherent descriptor or ring register access.
    type Error;

    /// Write an unpublished coherent descriptor.
    ///
    /// # Errors
    /// The backend could not write the descriptor.
    fn write_descriptor(
        &mut self,
        index: usize,
        descriptor: RawDescriptor,
    ) -> Result<(), Self::Error>;

    /// Order all descriptor writes before notifying the device.
    ///
    /// # Errors
    /// The backend could not establish the publication barrier.
    fn publish_barrier(&mut self) -> Result<(), Self::Error>;

    /// Publish the new CPU producer index. Failure may be ambiguous.
    ///
    /// # Errors
    /// The doorbell write failed or its visibility is unknown.
    fn write_producer(&mut self, index: usize) -> Result<(), Self::Error>;

    /// Read the TX DMA consumer index.
    ///
    /// # Errors
    /// The device register could not be read.
    fn read_consumer(&mut self) -> Result<u32, Self::Error>;

    /// Acquire device completion before releasing TX metadata.
    ///
    /// # Errors
    /// The backend could not establish the completion barrier.
    fn consume_barrier(&mut self) -> Result<(), Self::Error>;

    /// Read an RX descriptor. If done is set, perform the DMA acquire
    /// barrier before reading the other writeback fields.
    ///
    /// # Errors
    /// The coherent descriptor could not be read.
    fn read_rx_descriptor(&mut self, index: usize) -> Result<RawDescriptor, Self::Error>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EntryKind {
    Tx { terminal: bool },
    Rx(Buffer),
}

#[derive(Debug)]
struct Entry<T> {
    kind: EntryKind,
    owner: T,
}

/// Caller-allocated CPU-only ownership slot, initially empty.
///
/// Once staged, owners are explicitly retired by rollback, completion or a
/// fenced drain. Dropping occupied storage must not unmap live DMA; misuse
/// retains the resources rather than freeing device-accessible memory.
#[derive(Debug)]
pub struct Slot<T>(Option<ManuallyDrop<Entry<T>>>);

impl<T> Slot<T> {
    /// Construct an empty CPU-only metadata slot.
    #[must_use = "allocate empty metadata before starting the ring"]
    pub const fn empty() -> Self {
        Self(None)
    }
}

/// Exclusive CPU-only metadata storage. A kernel implementation can own
/// its allocation; tests can borrow a slice without changing ring logic.
///
/// Implementations must keep the slice extent and slot order stable for
/// the entire time the storage belongs to a ring.
pub trait Storage {
    /// Unique resource owner associated with one descriptor.
    type Owner;

    /// Borrow the entire stable CPU metadata slot sequence.
    fn slots(&self) -> &[Slot<Self::Owner>];
    /// Exclusively borrow the same slots for ownership transitions.
    fn slots_mut(&mut self) -> &mut [Slot<Self::Owner>];
}

impl<T> Storage for &mut [Slot<T>] {
    type Owner = T;

    fn slots(&self) -> &[Slot<T>] {
        self
    }
    fn slots_mut(&mut self) -> &mut [Slot<T>] {
        self
    }
}

impl<T, const N: usize> Storage for [Slot<T>; N] {
    type Owner = T;

    fn slots(&self) -> &[Slot<T>] {
        self
    }
    fn slots_mut(&mut self) -> &mut [Slot<T>] {
        self
    }
}

/// Invalid initial ring geometry; both input owners are returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InitProblem {
    /// Storage extent or initial occupancy does not match the profile.
    Storage,
    /// Initial hardware index is outside the allocated ring.
    InitialIndex,
}

/// Failed ring construction, returning both original input owners.
#[derive(Debug)]
pub struct InitFailure<B, S> {
    /// Reason the constructor could not establish an empty ring.
    pub problem: InitProblem,
    /// Original backend, never transferred into the ring.
    pub backend: B,
    /// Original CPU-only metadata storage.
    pub storage: S,
}

/// Ring admission, completion, or backend failure.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// No free descriptor remains within the reserved capacity.
    Full,
    /// Operation does not match the physical ring direction.
    WrongDirection,
    /// Ambiguous or inconsistent ownership requires a device fence.
    Faulted,
    /// Normal admission is closed for fenced resource retirement.
    Draining,
    /// Drain was attempted before the external fence was asserted.
    NotDraining,
    /// A staged TX chain has no terminal descriptor yet.
    IncompleteChain,
    /// Device consumer index is outside the profile ring extent.
    InvalidConsumer(u32),
    /// Device consumer would retire descriptors not yet published.
    CompletionOutsidePublished,
    /// CPU slot occupancy disagrees with cursor ownership.
    MissingOwner,
    /// Hardware receive metadata violates the retained buffer extent.
    Descriptor(descriptor::Error),
    /// Coherent descriptor, barrier, or register operation failed.
    Io(E),
}

/// Unpublished stage failure preserves the caller's DMA mapping owner.
#[derive(Debug)]
pub struct StageFailure<T, E> {
    /// Reason staging failed before taking ownership of the mapping.
    pub error: Error<E>,
    /// Original mapping returned to the caller.
    pub owner: T,
}

/// RX buffer returned to the caller, which must synchronize its streaming
/// mapping for CPU access before interpreting any payload.
#[derive(Debug, Eq, PartialEq)]
pub struct Received<T> {
    /// Streaming mapping owner, still requiring CPU synchronization.
    pub owner: T,
    /// Exact validated mapping extent used when posting the descriptor.
    pub buffer: Buffer,
    /// Completion metadata read after the device acquire barrier.
    pub completion: RxCompletion,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Active,
    Faulted,
    Draining,
}

/// Exclusive CPU owner for a hardware WFDMA ring.
#[derive(Debug)]
pub struct Ring<B, S> {
    memory: RingMemory,
    slots: S,
    io: B,
    tail: usize,
    published: usize,
    staged: usize,
    confirmed: usize,
    open_tx_chain: bool,
    state: State,
}

impl<B: Io, S: Storage> Ring<B, S> {
    /// Construct after the device is stopped and the ring is empty, with
    /// the verified hardware CPU/DMA index and the exact bound backend.
    ///
    /// # Errors
    /// Metadata storage or initial index does not match the ring profile.
    pub fn new_after_reset(
        memory: RingMemory,
        slots: S,
        initial_index: usize,
        io: B,
    ) -> Result<Self, InitFailure<B, S>> {
        if slots.slots().len() != memory.kind().spec().count
            || slots.slots().iter().any(|slot| slot.0.is_some())
        {
            return Err(InitFailure {
                problem: InitProblem::Storage,
                backend: io,
                storage: slots,
            });
        }
        if initial_index >= slots.slots().len() {
            return Err(InitFailure {
                problem: InitProblem::InitialIndex,
                backend: io,
                storage: slots,
            });
        }
        Ok(Self {
            memory,
            slots,
            io,
            tail: initial_index,
            published: 0,
            staged: 0,
            confirmed: 0,
            open_tx_chain: false,
            state: State::Active,
        })
    }

    /// Number of descriptors available to stage on an active ring.
    ///
    /// # Errors
    /// The ring is faulted or draining.
    pub fn available(&self) -> Result<usize, Error<B::Error>> {
        self.require_active()?;
        Ok(self.kind().capacity() - self.queued())
    }

    /// Count of published and unpublished descriptor owners.
    #[must_use = "account for both published and unpublished descriptor owners"]
    pub const fn queued(&self) -> usize {
        self.published + self.staged
    }

    /// Count of descriptor owners visible to the device.
    #[must_use = "only published owners can be retired by the device"]
    pub const fn published(&self) -> usize {
        self.published
    }

    /// Borrow the not-yet-published descriptor owners in producer order.
    /// The caller can preflight the corresponding ownership transitions
    /// before the single producer doorbell.
    pub fn staged_owners(&self) -> impl Iterator<Item = &S::Owner> {
        (0..self.staged).filter_map(|index| {
            self.slots.slots()[self.offset(self.published + index)]
                .0
                .as_ref()
                .map(|entry| &entry.owner)
        })
    }

    /// Whether the ring requires fenced recovery before reuse.
    #[must_use = "check whether device recovery is required"]
    pub fn is_faulted(&self) -> bool {
        self.state == State::Faulted
    }

    const fn require_active(&self) -> Result<(), Error<B::Error>> {
        match self.state {
            State::Active => Ok(()),
            State::Faulted => Err(Error::Faulted),
            State::Draining => Err(Error::Draining),
        }
    }

    /// Physical queue bound to this ring and its backend.
    #[must_use = "bind the ring to its hardware queue"]
    pub const fn kind(&self) -> RingKind {
        self.memory.kind()
    }

    fn offset(&self, distance: usize) -> usize {
        (self.tail + distance) % self.slots.slots().len()
    }

    fn stage(
        &mut self,
        owner: S::Owner,
        kind: EntryKind,
        descriptor: RawDescriptor,
    ) -> Result<(), StageFailure<S::Owner, B::Error>> {
        if let Err(error) = self.require_active() {
            return Err(StageFailure { error, owner });
        }
        if self.queued() == self.kind().capacity() {
            return Err(StageFailure {
                error: Error::Full,
                owner,
            });
        }
        let index = self.offset(self.queued());
        if self.slots.slots()[index].0.is_some() {
            self.state = State::Faulted;
            return Err(StageFailure {
                error: Error::MissingOwner,
                owner,
            });
        }
        if let Err(error) = self.io.write_descriptor(index, descriptor) {
            return Err(StageFailure {
                error: Error::Io(error),
                owner,
            });
        }
        self.slots.slots_mut()[index].0 = Some(ManuallyDrop::new(Entry { kind, owner }));
        self.staged += 1;
        if let EntryKind::Tx { terminal } = kind {
            self.open_tx_chain = !terminal;
        }
        Ok(())
    }

    /// Stage a TX descriptor while retaining its mapping owner.
    ///
    /// # Errors
    /// Wrong direction, inactive/full ring, or backend write failure.
    pub fn stage_tx(
        &mut self,
        descriptor: TxDescriptor,
        owner: S::Owner,
    ) -> Result<(), StageFailure<S::Owner, B::Error>> {
        if !self.kind().is_tx() {
            return Err(StageFailure {
                error: Error::WrongDirection,
                owner,
            });
        }
        self.stage(
            owner,
            EntryKind::Tx {
                terminal: descriptor.terminal(),
            },
            descriptor.raw(),
        )
    }

    /// Stage an RX buffer and its streaming mapping owner.
    ///
    /// # Errors
    /// Wrong direction, inactive/full ring, or backend write failure.
    pub fn stage_rx(
        &mut self,
        buffer: Buffer,
        owner: S::Owner,
    ) -> Result<(), StageFailure<S::Owner, B::Error>> {
        if self.kind().is_tx() {
            return Err(StageFailure {
                error: Error::WrongDirection,
                owner,
            });
        }
        self.stage(owner, EntryKind::Rx(buffer), descriptor::rx(buffer))
    }

    /// Roll back the most recently staged (not yet published) owner.
    ///
    /// # Errors
    /// The ring is inactive or its CPU metadata is inconsistent.
    pub fn cancel_last_staged(&mut self) -> Result<Option<S::Owner>, Error<B::Error>> {
        self.require_active()?;
        if self.staged == 0 {
            return Ok(None);
        }
        let index = self.offset(self.queued() - 1);
        let Some(entry) = self.slots.slots_mut()[index].0.take() else {
            self.state = State::Faulted;
            return Err(Error::MissingOwner);
        };
        self.staged -= 1;
        self.open_tx_chain = if self.staged == 0 {
            false
        } else {
            let previous = self.offset(self.queued() - 1);
            matches!(
                self.slots.slots()[previous]
                    .0
                    .as_ref()
                    .map(|entry| entry.kind),
                Some(EntryKind::Tx { terminal: false })
            )
        };
        Ok(Some(ManuallyDrop::into_inner(entry).owner))
    }

    /// Publish all staged owners with one producer update.
    ///
    /// # Errors
    /// The ring is inactive, the TX chain incomplete, or publication failed.
    /// Ambiguous doorbell failure faults the ring and retains every owner.
    pub fn publish(&mut self) -> Result<usize, Error<B::Error>> {
        self.require_active()?;
        if self.open_tx_chain {
            return Err(Error::IncompleteChain);
        }
        let count = self.staged;
        if count == 0 {
            return Ok(0);
        }
        self.io.publish_barrier().map_err(Error::Io)?;
        let producer = self.offset(self.queued());
        if let Err(error) = self.io.write_producer(producer) {
            self.state = State::Faulted;
            return Err(Error::Io(error));
        }
        self.published += count;
        self.staged = 0;
        Ok(count)
    }

    fn refresh_tx(&mut self) -> Result<(), Error<B::Error>> {
        let raw = self.io.read_consumer().map_err(Error::Io)?;
        let Ok(index) = usize::try_from(raw) else {
            self.state = State::Faulted;
            return Err(Error::InvalidConsumer(raw));
        };
        if index >= self.slots.slots().len() {
            self.state = State::Faulted;
            return Err(Error::InvalidConsumer(raw));
        }
        let distance = if index >= self.tail {
            index - self.tail
        } else {
            self.slots.slots().len() - self.tail + index
        };
        if distance > self.published {
            self.state = State::Faulted;
            return Err(Error::CompletionOutsidePublished);
        }
        if distance > self.confirmed {
            self.io.consume_barrier().map_err(Error::Io)?;
            self.confirmed = distance;
        }
        Ok(())
    }

    fn take_front(&mut self) -> Result<Entry<S::Owner>, Error<B::Error>> {
        let Some(entry) = self.slots.slots_mut()[self.tail].0.take() else {
            self.state = State::Faulted;
            return Err(Error::MissingOwner);
        };
        self.tail = self.offset(1);
        Ok(ManuallyDrop::into_inner(entry))
    }

    /// Retire the next consumed TX descriptor. A cached consumer observation
    /// amortizes register reads across a batch.
    ///
    /// # Errors
    /// Wrong direction, inactive ring, invalid hardware index or backend error.
    pub fn poll_tx(&mut self) -> Result<Option<S::Owner>, Error<B::Error>> {
        self.require_active()?;
        if !self.kind().is_tx() {
            return Err(Error::WrongDirection);
        }
        if self.published == 0 {
            return Ok(None);
        }
        if self.confirmed == 0 {
            self.refresh_tx()?;
        }
        if self.confirmed == 0 {
            return Ok(None);
        }
        let entry = self.take_front()?;
        self.confirmed -= 1;
        self.published -= 1;
        Ok(Some(entry.owner))
    }

    fn rx_completion_at(
        &mut self,
        index: usize,
    ) -> Result<Option<(Buffer, RxCompletion)>, Error<B::Error>> {
        let Some(EntryKind::Rx(buffer)) =
            self.slots.slots()[index].0.as_ref().map(|entry| entry.kind)
        else {
            self.state = State::Faulted;
            return Err(Error::MissingOwner);
        };
        let raw = self.io.read_rx_descriptor(index).map_err(Error::Io)?;
        match raw.rx_completion(buffer) {
            Ok(completion) => Ok(completion.map(|completion| (buffer, completion))),
            Err(error) => {
                self.state = State::Faulted;
                Err(Error::Descriptor(error))
            }
        }
    }

    /// Capture the contiguous DMA-done prefix without taking ownership.
    ///
    /// The caller must establish the producer's publication fence first.
    /// The result bounds the already-visible work, not the number of
    /// buffers posted for future traffic. A later descriptor behind the
    /// first incomplete one is outside this ordered prefix.
    ///
    /// # Errors
    /// Wrong direction, inactive ring, invalid RX geometry or backend error.
    pub fn completed_rx_prefix(&mut self) -> Result<usize, Error<B::Error>> {
        self.require_active()?;
        if self.kind().is_tx() {
            return Err(Error::WrongDirection);
        }
        for distance in 0..self.published {
            if self.rx_completion_at(self.offset(distance))?.is_none() {
                return Ok(distance);
            }
        }
        Ok(self.published)
    }

    /// Retire the next DMA-done RX descriptor, validating its returned extent.
    ///
    /// # Errors
    /// Wrong direction, inactive ring, invalid RX geometry or backend error.
    pub fn poll_rx(&mut self) -> Result<Option<Received<S::Owner>>, Error<B::Error>> {
        self.require_active()?;
        if self.kind().is_tx() {
            return Err(Error::WrongDirection);
        }
        if self.published == 0 {
            return Ok(None);
        }
        let Some((buffer, completion)) = self.rx_completion_at(self.tail)? else {
            return Ok(None);
        };
        let entry = self.take_front()?;
        self.published -= 1;
        Ok(Some(Received {
            owner: entry.owner,
            buffer,
            completion,
        }))
    }

    /// Borrow the bound backend for identity checks without allowing register
    /// mutation outside the ring owner.
    #[must_use = "inspect the bound backend identity"]
    pub const fn backend(&self) -> &B {
        &self.io
    }

    /// Recover both owners only after a fenced drain emptied all slots.
    /// A failed attempt returns the still-owning ring.
    ///
    /// # Errors
    /// The ring has not been fenced and drained.
    pub fn into_parts_after_drain(self) -> Result<(B, S), Self> {
        if self.state != State::Draining || self.queued() != 0 {
            return Err(self);
        }
        Ok((self.io, self.slots))
    }

    /// Stop normal operations after the platform has fenced all old DMA.
    /// The caller must not assert this fence merely because an IRQ stopped.
    pub const fn begin_drain_after_fence(&mut self) {
        self.state = State::Draining;
        self.confirmed = 0;
    }

    /// Return all remaining owners, including ambiguous publication and
    /// unpublished descriptors, only after the external DMA fence.
    ///
    /// # Errors
    /// Drain was not enabled or CPU ownership metadata is inconsistent.
    pub fn drain_next(&mut self) -> Result<Option<S::Owner>, Error<B::Error>> {
        if self.state != State::Draining {
            return Err(Error::NotDraining);
        }
        if self.queued() == 0 {
            return Ok(None);
        }
        let entry = self.take_front()?;
        if self.published != 0 {
            self.published -= 1;
        } else {
            self.staged -= 1;
        }
        Ok(Some(entry.owner))
    }
}
