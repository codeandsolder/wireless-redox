// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Ring geometry and cursor semantics from ath12k/hal.c.
//! Host-side SRNG cursors and explicit DMA publication boundaries.
//!
//! The kernel adapter owns the actual DMA memory, remote pointer and doorbell.
//! This layer neither dereferences device memory nor substitutes Rust atomics
//! for Linux DMA barriers. One host producer or consumer owns each ring.

/// Ring cursor geometry or remote progress validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Descriptor count or word stride is invalid.
    InvalidGeometry,
    /// Hardware pointer is outside the ring or not descriptor-aligned.
    InvalidRemotePointer(u32),
    /// Device consumed more source descriptors than the host published.
    RemoteAdvancedBeyondPublished,
    /// Device produced more destination descriptors than the host released.
    RemoteOverranConsumer,
    /// A new snapshot would abandon processed but unreleased slots.
    UnreleasedDestination,
}

/// A ring with word offsets, an arbitrary descriptor stride and one unused
/// slot to distinguish empty from full. No power-of-two assumption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Geometry {
    entries: u32,
    stride: u32,
    words: u32,
}

impl Geometry {
    /// Build a ring geometry from a descriptor count and byte stride.
    ///
    /// # Errors
    /// Requires at least two entries, a positive word-aligned stride and
    /// a representable total word extent.
    pub fn new(entries: u32, entry_bytes: u32) -> Result<Self, Error> {
        if entries < 2 || entry_bytes == 0 || !entry_bytes.is_multiple_of(4) {
            return Err(Error::InvalidGeometry);
        }
        let stride = entry_bytes / 4;
        let words = entries.checked_mul(stride).ok_or(Error::InvalidGeometry)?;
        Ok(Self {
            entries,
            stride,
            words,
        })
    }

    /// Total physical descriptor slots including the reserved empty slot.
    #[must_use = "allocate the ring with this descriptor count"]
    pub const fn entries(self) -> u32 {
        self.entries
    }

    /// Maximum simultaneous outstanding descriptors.
    #[must_use = "the ring reserves one slot"]
    pub const fn capacity(self) -> u32 {
        self.entries - 1
    }

    /// Total ring extent in 32-bit words.
    #[must_use = "program the hardware ring size in words"]
    pub const fn words(self) -> u32 {
        self.words
    }

    /// Descriptor stride in 32-bit words.
    #[must_use = "program the descriptor stride in words"]
    pub const fn stride_words(self) -> u32 {
        self.stride
    }

    const fn next(self, index: u32) -> u32 {
        if index == self.entries - 1 {
            0
        } else {
            index + 1
        }
    }

    const fn distance(self, from: u32, to: u32) -> u32 {
        if to >= from {
            to - from
        } else {
            self.entries - from + to
        }
    }

    const fn offset(self, index: u32) -> u32 {
        index * self.stride
    }

    const fn decode(self, offset: u32) -> Result<u32, Error> {
        if offset >= self.words || !offset.is_multiple_of(self.stride) {
            return Err(Error::InvalidRemotePointer(offset));
        }
        Ok(offset / self.stride)
    }

    const fn slot(self, index: u32) -> Slot {
        Slot {
            index,
            offset_words: self.offset(index),
        }
    }
}

/// A descriptor position, not a packet identity or completion cookie.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot {
    index: u32,
    offset_words: u32,
}
impl Slot {
    /// Logical descriptor index within the physical ring.
    #[must_use = "use the slot to address the descriptor or pending owner"]
    pub const fn index(self) -> u32 {
        self.index
    }

    /// Byte-addressable descriptor location expressed in 32-bit words.
    #[must_use = "the offset addresses the DMA descriptor in words"]
    pub const fn offset_words(self) -> u32 {
        self.offset_words
    }
}

/// A uniquely owned, already initialized ring backend.
///
/// Remote pointer reads must be single-copy accesses. Publication methods
/// must implement the appropriate Linux barriers and pointer write (shared
/// LMAC memory or UMAC MMIO), not just an atomic release store. The backend
/// must not independently advance host pointers or reset the hardware.
pub trait RemoteIo {
    /// Read the remote pointer as a single-copy word offset.
    fn read_remote(&mut self) -> u32;
    /// Order descriptor access after observing remote pointer progress.
    fn acquire_remote(&mut self);
}

/// Backend for a host-produced ring.
pub trait SourceIo: RemoteIo {
    /// Order descriptor writes before publishing a source head.
    fn publish_head(&mut self, offset_words: u32);
}

/// Backend for a host-consumed ring.
pub trait DestinationIo: RemoteIo {
    /// Order descriptor reads before returning slots to the device.
    fn publish_tail(&mut self, offset_words: u32);
}

/// Same-boot reset access through the original descriptor and pointer
/// backend.
///
/// The platform supplies its retained powered mapping, never a
/// replacement allocation. Shared by UMAC and firmware-owned rings.
pub trait RestoreIo<C: ?Sized> {
    /// Physical access failure.
    type ResetError;

    /// Rebuild the same allocation and writeback slot after paired host
    /// producers have joined and the upper owner reconciled descriptors.
    /// # Errors
    /// Failed or uncertain restoration retains the original owner.
    fn restore_for_recovery(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        context: &C,
    ) -> Result<crate::srng_hw::restore::Progress, crate::srng_hw::restore::Error<Self::ResetError>>;
}

/// Host-managed ring with a physical disable operation.
pub trait ResetIo<C: ?Sized>: RestoreIo<C> {
    /// Disable the original ring, returning its earliest restoration time.
    /// # Errors
    /// Invalid or expired paired stage, or failed physical access.
    fn disable_for_recovery(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        context: &C,
    ) -> Result<u64, crate::srng_hw::restore::Error<Self::ResetError>>;
}

/// Source ring with independent private head, published head, device tail
/// and reclaimed tail. Descriptor consumption is not packet completion.
#[derive(Debug)]
pub struct Source<B> {
    geometry: Geometry,
    io: B,
    head: u32,
    published: u32,
    remote: u32,
    reclaimed: u32,
}

impl<B: SourceIo> Source<B> {
    /// Start a fresh ring whose host/device cursors are all zero.
    /// The caller must initialize the backend before passing ownership.
    pub const fn new(geometry: Geometry, io: B) -> Self {
        Self {
            geometry,
            io,
            head: 0,
            published: 0,
            remote: 0,
            reclaimed: 0,
        }
    }

    /// Disable the actual original ring during the paired post-reset
    /// start stage. No software cursor or packet owner changes yet.
    /// # Errors
    /// Propagates original backend failure.
    pub fn disable_for_recovery<C: ?Sized>(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        context: &C,
    ) -> Result<u64, crate::srng_hw::restore::Error<B::ResetError>>
    where
        B: ResetIo<C>,
    {
        self.io.disable_for_recovery(permit, context)
    }

    /// Rebase the original software cursor only after its physical ring
    /// has been reconstructed. The actual upper descriptor owner must
    /// reconcile outstanding packets/commands before calling this.
    /// Repeated progress for the same serial never resets a cursor twice.
    /// # Errors
    /// Failed or uncertain hardware restoration preserves the cursor.
    pub fn restore_for_recovery<C: ?Sized>(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        context: &C,
    ) -> Result<crate::srng_hw::restore::Progress, crate::srng_hw::restore::Error<B::ResetError>>
    where
        B: RestoreIo<C>,
    {
        let progress = self
            .io
            .restore_for_recovery(permit, group_ready_ns, context)?;
        if progress == crate::srng_hw::restore::Progress::Restored {
            self.head = 0;
            self.published = 0;
            self.remote = 0;
            self.reclaimed = 0;
        }
        Ok(progress)
    }

    /// Extract the backend after the enclosing owner has fenced retirement.
    pub fn into_io(self) -> B {
        self.io
    }

    /// Validated physical source-ring geometry.
    #[must_use = "ring geometry bounds descriptors and pending owner storage"]
    pub const fn geometry(&self) -> Geometry {
        self.geometry
    }

    /// Number of descriptor slots available for staging.
    #[must_use = "source free space excludes unreclaimed and staged entries"]
    pub const fn free(&self) -> u32 {
        self.geometry.capacity() - self.geometry.distance(self.reclaimed, self.head)
    }

    /// Number of staged descriptors not yet published to the device.
    #[must_use = "staged entries still belong to the host"]
    pub const fn staged(&self) -> u32 {
        self.geometry.distance(self.published, self.head)
    }

    /// Number of published descriptors not yet reclaimed by the host.
    #[must_use = "bound completion progress to published, unreclaimed entries"]
    pub const fn outstanding(&self) -> u32 {
        self.geometry.distance(self.reclaimed, self.published)
    }

    /// Number of remotely consumed descriptors ready for reclamation.
    #[must_use = "consumed descriptors are ready for software reclamation"]
    pub const fn consumed(&self) -> u32 {
        self.geometry.distance(self.reclaimed, self.remote)
    }

    /// Refresh the hardware tail, allowing only consumption of published
    /// descriptors. A corrupt pointer never mutates the software cursors.
    ///
    /// # Errors
    /// Rejects unaligned, out-of-range or impossible remote progress.
    pub fn refresh(&mut self) -> Result<u32, Error> {
        let next = self.geometry.decode(self.io.read_remote())?;
        let progress = self.geometry.distance(self.remote, next);
        if progress > self.geometry.distance(self.remote, self.published) {
            return Err(Error::RemoteAdvancedBeyondPublished);
        }
        if progress != 0 {
            self.io.acquire_remote();
            self.remote = next;
        }
        Ok(progress)
    }

    /// The next private descriptor; availability is checked against the
    /// reclaimed tail, not merely the hardware tail.
    pub(crate) const fn next_slot(&self) -> Option<Slot> {
        if self.free() == 0 {
            None
        } else {
            Some(self.geometry.slot(self.head))
        }
    }

    /// Stage a descriptor and its accounting/owner before advancing the
    /// private head. The closure must roll back any owner on error and
    /// must not publish the doorbell itself.
    ///
    /// # Errors
    /// Returns the staging error without advancing the head. A full ring
    /// returns false and does not invoke the closure.
    pub fn stage<E>(
        &mut self,
        write: impl FnOnce(&mut B, Slot) -> Result<(), E>,
    ) -> Result<bool, E> {
        let Some(slot) = self.next_slot() else {
            return Ok(false);
        };
        write(&mut self.io, slot)?;
        self.head = self.geometry.next(self.head);
        Ok(true)
    }

    /// Stage an entire batch or leave the private head unchanged.
    ///
    /// Earlier descriptor bytes may have been written on failure but remain
    /// unreachable by hardware. The caller must cancel all associated
    /// unpublished owner reservations; the writer must never publish.
    ///
    /// # Errors
    /// Returns the first write error. Insufficient ring capacity returns
    /// false without invoking the writer.
    pub fn stage_batch<E>(
        &mut self,
        count: u32,
        mut write: impl FnMut(&mut B, Slot, u32) -> Result<(), E>,
    ) -> Result<bool, E> {
        if count > self.free() {
            return Ok(false);
        }
        let mut next = self.head;
        for index in 0..count {
            write(&mut self.io, self.geometry.slot(next), index)?;
            next = self.geometry.next(next);
        }
        self.head = next;
        Ok(true)
    }

    /// Reclaim a consumed descriptor, for rings whose completion owner
    /// is attached to the descriptor itself (for example CE source).
    ///
    /// # Errors
    /// A failed reclamation leaves the cursor unchanged.
    pub fn reclaim<E>(
        &mut self,
        read: impl FnOnce(&mut B, Slot) -> Result<(), E>,
    ) -> Result<bool, E> {
        if self.reclaimed == self.remote {
            return Ok(false);
        }
        read(&mut self.io, self.geometry.slot(self.reclaimed))?;
        self.reclaimed = self.geometry.next(self.reclaimed);
        Ok(true)
    }

    /// Reclaim consumed descriptor space without reading descriptors.
    /// Use only when packet/status owners are tracked independently.
    pub const fn reclaim_consumed(&mut self) -> u32 {
        let count = self.consumed();
        self.reclaimed = self.remote;
        count
    }

    /// Publish all successfully staged entries in one ordered doorbell.
    /// The adapter must implement the appropriate DMA/MMIO barrier.
    pub fn publish(&mut self) -> u32 {
        let count = self.staged();
        if count != 0 {
            self.published = self.head;
            self.io.publish_head(self.geometry.offset(self.head));
        }
        count
    }

    pub(crate) fn publish_with(&mut self, mut before: impl FnMut(Slot)) -> u32 {
        let count = self.staged();
        if count == 0 {
            return 0;
        }
        let mut index = self.published;
        while index != self.head {
            before(self.geometry.slot(index));
            index = self.geometry.next(index);
        }
        self.publish()
    }
}

/// Destination ring. Reading a descriptor and returning its slot to the
/// hardware are separate operations, allowing one release per batch.
#[derive(Debug)]
pub struct Destination<B> {
    geometry: Geometry,
    io: B,
    tail: u32,
    released: u32,
    remote: u32,
}

impl<B: DestinationIo> Destination<B> {
    /// Start a fresh initialized ring with zero host/device cursors.
    pub const fn new(geometry: Geometry, io: B) -> Self {
        Self {
            geometry,
            io,
            tail: 0,
            released: 0,
            remote: 0,
        }
    }

    /// Disable the actual original ring during the paired post-reset
    /// start stage. No software cursor or packet owner changes yet.
    /// # Errors
    /// Propagates original backend failure.
    pub fn disable_for_recovery<C: ?Sized>(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        context: &C,
    ) -> Result<u64, crate::srng_hw::restore::Error<B::ResetError>>
    where
        B: ResetIo<C>,
    {
        self.io.disable_for_recovery(permit, context)
    }

    /// Rebase the original software cursor only after its physical ring
    /// has been reconstructed. The actual upper descriptor owner must
    /// reconcile outstanding packets/commands before calling this.
    /// Repeated progress for the same serial never resets a cursor twice.
    /// # Errors
    /// Failed or uncertain hardware restoration preserves the cursor.
    pub fn restore_for_recovery<C: ?Sized>(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        context: &C,
    ) -> Result<crate::srng_hw::restore::Progress, crate::srng_hw::restore::Error<B::ResetError>>
    where
        B: RestoreIo<C>,
    {
        let progress = self
            .io
            .restore_for_recovery(permit, group_ready_ns, context)?;
        if progress == crate::srng_hw::restore::Progress::Restored {
            self.tail = 0;
            self.released = 0;
            self.remote = 0;
        }
        Ok(progress)
    }

    /// Extract the backend after the enclosing owner has fenced retirement.
    pub fn into_io(self) -> B {
        self.io
    }

    /// Validated physical destination-ring geometry.
    #[must_use = "match the physical destination ring descriptor geometry"]
    pub const fn geometry(&self) -> Geometry {
        self.geometry
    }

    /// Take one finite acquired head-pointer snapshot. No further head
    /// refresh is permitted until the snapshot is released by its caller.
    ///
    /// # Errors
    /// Rejects an invalid or impossible device head pointer.
    pub fn snapshot(&mut self) -> Result<Snapshot<'_, B>, Error> {
        if self.processed() != 0 {
            return Err(Error::UnreleasedDestination);
        }
        self.refresh()?;
        let remaining = self.available();
        Ok(Snapshot {
            ring: self,
            remaining,
        })
    }

    /// Number of acquired destination descriptors not yet processed.
    #[must_use = "available entries may be read after the DMA acquire"]
    pub const fn available(&self) -> u32 {
        self.geometry.distance(self.tail, self.remote)
    }

    /// Number of processed descriptors not yet returned to the device.
    #[must_use = "processed descriptors remain private until released"]
    pub const fn processed(&self) -> u32 {
        self.geometry.distance(self.released, self.tail)
    }

    /// Observe the hardware head and order descriptor access after it.
    ///
    /// # Errors
    /// Rejects invalid offsets and progress beyond the released capacity.
    pub fn refresh(&mut self) -> Result<u32, Error> {
        let next = self.geometry.decode(self.io.read_remote())?;
        let progress = self.geometry.distance(self.remote, next);
        let free = self.geometry.capacity() - self.geometry.distance(self.released, self.remote);
        if progress > free {
            return Err(Error::RemoteOverranConsumer);
        }
        if progress != 0 {
            self.io.acquire_remote();
            self.remote = next;
        }
        Ok(progress)
    }

    /// Consume one available descriptor. Its slot cannot be reused by the
    /// device until release; the closure must not retain borrowed DMA data.
    ///
    /// # Errors
    /// A failed read leaves the current descriptor available for retry.
    pub fn consume<E>(
        &mut self,
        read: impl FnOnce(&mut B, Slot) -> Result<(), E>,
    ) -> Result<bool, E> {
        if self.tail == self.remote {
            return Ok(false);
        }
        read(&mut self.io, self.geometry.slot(self.tail))?;
        self.tail = self.geometry.next(self.tail);
        Ok(true)
    }

    /// Current published host tail in physical DWORD units. Useful for
    /// verifying an ordered doorbell publication without a second cursor.
    #[must_use = "verify ordered release publication against the original cursor"]
    pub const fn released_offset(&self) -> u32 {
        self.geometry.offset(self.released)
    }

    /// Return all processed descriptor slots in one ordered pointer update.
    pub fn release(&mut self) -> u32 {
        let count = self.processed();
        if count != 0 {
            self.released = self.tail;
            self.io.publish_tail(self.geometry.offset(self.tail));
        }
        count
    }
}

/// Caller-provided bounded scratch must be vacant before any ring work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OccupiedScratch;

/// Successful prefix and read fault are reported together. A failed
/// descriptor remains device-owned and available for explicit retry.
#[derive(Debug, Eq, PartialEq)]
pub struct BatchReport<E> {
    /// Number of descriptors copied and released in this batch.
    pub copied: u32,
    /// Number of entries remaining in the original acquired snapshot.
    pub remaining: u32,
    /// Read fault that stopped the batch, retaining its successful prefix.
    pub fault: Option<E>,
}

/// One finite acquired snapshot, even when processed in multiple batches.
///
/// Descriptor slots are released after copying, before packet/queue owner
/// callbacks, so the ring cursor is independent of those locks.
#[derive(Debug)]
pub struct Snapshot<'a, B> {
    ring: &'a mut Destination<B>,
    remaining: u32,
}

impl<B: DestinationIo> Snapshot<'_, B> {
    /// Number of entries remaining in the original finite snapshot.
    #[must_use = "bound this poll by the original acquired head"]
    pub const fn remaining(&self) -> u32 {
        self.remaining
    }

    /// Copy an acquired prefix into vacant output storage. The reader may
    /// stop after a successful record (e.g. at the logical MSDU budget).
    /// Failure leaves that descriptor unconsumed and returns all earlier
    /// records. The original snapshot never follows a moving producer.
    ///
    /// # Errors
    /// Occupied scratch is rejected before touching any ring slot.
    pub fn batch<T, E>(
        &mut self,
        output: &mut [Option<T>],
        mut read: impl FnMut(&mut B, Slot) -> Result<(T, bool), E>,
    ) -> Result<BatchReport<E>, OccupiedScratch> {
        if output.iter().any(Option::is_some) {
            return Err(OccupiedScratch);
        }
        let mut copied = 0;
        let mut fault = None;
        for target in output {
            if self.remaining == 0 {
                break;
            }
            let mut stop = false;
            match self.ring.consume(|io, slot| {
                let (record, done) = read(io, slot)?;
                *target = Some(record);
                stop = done;
                Ok(())
            }) {
                Ok(true) => {
                    self.remaining -= 1;
                    copied += 1;
                    if stop {
                        break;
                    }
                }
                Ok(false) => break,
                Err(error) => {
                    fault = Some(error);
                    break;
                }
            }
        }
        self.ring.release();
        Ok(BatchReport {
            copied,
            remaining: self.remaining,
            fault,
        })
    }
}
