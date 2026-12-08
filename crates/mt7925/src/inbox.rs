// SPDX-License-Identifier: GPL-2.0-only
//! Bounded MCU message handoff and transmit-progress accounting.
//!
//! The caller supplies storage and synchronization. Moving a receive chain
//! into a mailbox does not copy its packet bytes or allocate memory.

use crate::{
    pci::RingKind,
    rx::{self, Frame},
    session::Epoch,
};

/// Stable caller-owned slots for a bounded FIFO.
pub trait Storage {
    /// Item whose ownership transfers through the queue.
    type Item;

    /// Inspect all slots in storage order.
    fn slots(&self) -> &[Option<Self::Item>];

    /// Mutate the same stable sequence of slots.
    fn slots_mut(&mut self) -> &mut [Option<Self::Item>];
}

impl<T, const N: usize> Storage for [Option<T>; N] {
    type Item = T;

    fn slots(&self) -> &[Option<T>] {
        self
    }

    fn slots_mut(&mut self) -> &mut [Option<T>] {
        self
    }
}

impl<T> Storage for &mut [Option<T>] {
    type Item = T;

    fn slots(&self) -> &[Option<T>] {
        self
    }

    fn slots_mut(&mut self) -> &mut [Option<T>] {
        self
    }
}

/// Fixed-capacity FIFO with explicit item transfer and no allocations.
#[derive(Debug)]
pub struct Fifo<S> {
    storage: S,
    head: usize,
    count: usize,
}

impl<S: Storage> Fifo<S> {
    /// Bind empty, nonzero storage.
    ///
    /// # Errors
    /// Invalid storage is returned unchanged.
    pub fn new(storage: S) -> Result<Self, S> {
        if storage.slots().is_empty() || storage.slots().iter().any(Option::is_some) {
            return Err(storage);
        }
        Ok(Self {
            storage,
            head: 0,
            count: 0,
        })
    }

    /// Number of occupied slots.
    #[must_use = "inspect queue occupancy"]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether there are no queued owners.
    #[must_use = "check before attempting to retire an owner"]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Number of remaining free slots.
    #[must_use = "check capacity before a multi-owner handoff"]
    pub fn available(&self) -> usize {
        self.storage.slots().len() - self.count
    }

    /// Append one owner, preserving it if the FIFO is full.
    ///
    /// # Errors
    /// All slots are occupied; the item is returned unchanged.
    pub fn push(&mut self, item: S::Item) -> Result<(), S::Item> {
        if self.available() == 0 {
            return Err(item);
        }
        let capacity = self.storage.slots().len();
        let tail = if self.count >= capacity - self.head {
            self.count - (capacity - self.head)
        } else {
            self.head + self.count
        };
        let slot = &mut self.storage.slots_mut()[tail];
        if slot.is_some() {
            return Err(item);
        }
        *slot = Some(item);
        self.count += 1;
        Ok(())
    }

    /// Retire the oldest owner, preserving FIFO ordering over wraps.
    pub fn pop(&mut self) -> Option<S::Item> {
        if self.is_empty() {
            return None;
        }
        let item = self.storage.slots_mut()[self.head].take()?;
        self.head += 1;
        if self.head == self.storage.slots().len() {
            self.head = 0;
        }
        self.count -= 1;
        Some(item)
    }
}

/// Invalid complete-message handoff or copy geometry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Preallocated message storage is occupied or not large enough.
    Storage,
    /// Frame is empty or some of its original fragments were already taken.
    Incomplete,
    /// Scratch or an actual packet extent disagrees with descriptor metadata.
    Extent,
    /// The physical ring is not a receive ring.
    Source,
}

/// A movable MCU message record with preallocated CPU-only fragment slots.
#[derive(Debug)]
pub struct Message<S> {
    storage: S,
    origin: Option<(Epoch, RingKind)>,
    count: usize,
    length: usize,
}

impl<S: rx::Storage> Message<S> {
    /// Bind empty, nonzero fragment storage.
    ///
    /// # Errors
    /// Invalid storage is returned unchanged.
    pub fn new(storage: S) -> Result<Self, S> {
        if storage.slots().is_empty() || storage.slots().iter().any(Option::is_some) {
            return Err(storage);
        }
        Ok(Self {
            storage,
            origin: None,
            count: 0,
            length: 0,
        })
    }

    /// Move every original fragment out of a complete frame after validating
    /// the entire handoff. No packet bytes are copied.
    ///
    /// # Errors
    /// Storage is occupied, too small, or the frame no longer owns all bytes.
    pub fn fill(
        &mut self,
        epoch: Epoch,
        ring: RingKind,
        frame: &mut Frame<'_, S::Owner>,
    ) -> Result<(), Error> {
        if ring.is_tx() {
            return Err(Error::Source);
        }
        if self.origin.is_some() {
            return Err(Error::Storage);
        }
        let count = frame.fragments().count();
        if count > self.storage.slots().len() {
            return Err(Error::Storage);
        }
        let length = frame.fragments().try_fold(0_usize, |length, fragment| {
            length.checked_add(usize::from(fragment.completion.len))
        });
        if count == 0 || length != Some(frame.length()) {
            return Err(Error::Incomplete);
        }
        for (slot, fragment) in self
            .storage
            .slots_mut()
            .iter_mut()
            .zip(frame.take_fragments())
        {
            *slot = Some(fragment);
        }
        self.count = count;
        self.length = frame.length();
        self.origin = Some((epoch, ring));
        Ok(())
    }

    /// Original epoch and physical receive stream, including before a copy.
    #[must_use = "match the message to the active MCU session"]
    pub const fn origin(&self) -> Option<(Epoch, RingKind)> {
        self.origin
    }

    /// Copy the complete response into the caller's contiguous scratch
    /// outside the mailbox lock. Validate all extents before the copy.
    ///
    /// # Errors
    /// No complete message, insufficient scratch or inconsistent owner extent.
    pub fn copy_into(
        &self,
        scratch: &mut [u8],
        bytes: impl for<'a> Fn(&'a S::Owner) -> &'a [u8],
    ) -> Result<usize, Error> {
        if self.origin.is_none() {
            return Err(Error::Incomplete);
        }
        let output = scratch.get_mut(..self.length).ok_or(Error::Extent)?;
        let slots = &self.storage.slots()[..self.count];
        for slot in slots {
            let fragment = slot.as_ref().ok_or(Error::Incomplete)?;
            if bytes(&fragment.owner).len() != usize::from(fragment.completion.len) {
                return Err(Error::Extent);
            }
        }
        let mut tail = output;
        for slot in slots {
            let fragment = slot.as_ref().ok_or(Error::Incomplete)?;
            let source = bytes(&fragment.owner);
            let (target, rest) = tail
                .split_at_mut_checked(source.len())
                .ok_or(Error::Extent)?;
            target.copy_from_slice(source);
            tail = rest;
        }
        if !tail.is_empty() {
            return Err(Error::Extent);
        }
        Ok(self.length)
    }

    /// Retire CPU-only packet owners and recycle the empty message storage.
    pub fn clear(&mut self) {
        for slot in &mut self.storage.slots_mut()[..self.count] {
            *slot = None;
        }
        self.origin = None;
        self.count = 0;
        self.length = 0;
    }
}

/// A monotonic notification counter, independent of DMA completion itself.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Progress(u64);

impl Progress {
    /// Record a TX progress notification without permitting wraparound.
    ///
    /// Returns false if the counter is exhausted, requiring a new epoch.
    #[must_use = "close the mailbox if the counter is exhausted"]
    pub const fn notify(&mut self) -> bool {
        if let Some(next) = self.0.checked_add(1) {
            self.0 = next;
            true
        } else {
            false
        }
    }

    /// Compare a waiter's last observed counter and consume a new wakeup.
    ///
    /// The caller still has to read and validate the hardware consumer index.
    #[must_use = "avoid sleeping past a notification that preceded the wait"]
    pub const fn observe(self, cursor: &mut Self) -> bool {
        if self.0 == cursor.0 {
            false
        } else {
            *cursor = self;
            true
        }
    }
}
