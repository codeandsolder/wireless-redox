// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Ring geometry and cursor semantics from ath12k/hal.c.
//! Host-side SRNG cursors and explicit DMA publication boundaries.
//!
//! The kernel adapter owns the actual DMA memory, remote pointer and doorbell.
//! This layer neither dereferences device memory nor substitutes Rust atomics
//! for Linux DMA barriers. One host producer or consumer owns each ring.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidGeometry,
    InvalidRemotePointer(u32),
    RemoteAdvancedBeyondPublished,
    RemoteOverranConsumer,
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

    #[must_use = "allocate the ring with this descriptor count"]
    pub const fn entries(self) -> u32 {
        self.entries
    }

    #[must_use = "the ring reserves one slot"]
    pub const fn capacity(self) -> u32 {
        self.entries - 1
    }

    #[must_use = "program the hardware ring size in words"]
    pub const fn words(self) -> u32 {
        self.words
    }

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
    #[must_use = "use the slot to address the descriptor or pending owner"]
    pub const fn index(self) -> u32 {
        self.index
    }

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

    /// Extract the backend after the enclosing owner has fenced retirement.
    pub(crate) fn into_io(self) -> B {
        self.io
    }

    #[must_use = "ring geometry bounds descriptors and pending owner storage"]
    pub const fn geometry(&self) -> Geometry {
        self.geometry
    }

    #[must_use = "source free space excludes unreclaimed and staged entries"]
    pub const fn free(&self) -> u32 {
        self.geometry.capacity() - self.geometry.distance(self.reclaimed, self.head)
    }

    #[must_use = "staged entries still belong to the host"]
    pub const fn staged(&self) -> u32 {
        self.geometry.distance(self.published, self.head)
    }

    #[must_use = "bound completion progress to published, unreclaimed entries"]
    pub const fn outstanding(&self) -> u32 {
        self.geometry.distance(self.reclaimed, self.published)
    }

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

    /// Extract the backend after the enclosing owner has fenced retirement.
    pub(crate) fn into_io(self) -> B {
        self.io
    }

    #[must_use = "available entries may be read after the DMA acquire"]
    pub const fn available(&self) -> u32 {
        self.geometry.distance(self.tail, self.remote)
    }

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
