// SPDX-License-Identifier: GPL-2.0-only
//! Bounded FIFO of whole, already admitted receive owners.
//!
//! The physical receive path publishes one entire MPDU, not an individual
//! hardware-split MSDU. Overflow rejects the original owner atomically.
//! A single process consumer may retain one additional checked-out owner.

use core::ops::DerefMut;

/// Rejected admission retaining the original receive owner.
#[derive(Debug)]
pub enum Rejected<T> {
    /// All preallocated slots are occupied.
    Full(T),
    /// The original receive admission was paused or permanently closed.
    Closed(T),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Admission {
    Open,
    Paused,
    Closed,
}

/// Caller-allocated circular storage. Serialization is external.
#[derive(Debug)]
pub struct Queue<T, S> {
    slots: S,
    head: usize,
    tail: usize,
    len: usize,
    admission: Admission,
    types: core::marker::PhantomData<T>,
}

impl<T, S: DerefMut<Target = [Option<T>]>> Queue<T, S> {
    /// Prepare empty bounded storage.
    /// # Errors
    /// Empty or occupied input is returned intact.
    pub fn new(slots: S) -> Result<Self, S> {
        if slots.is_empty() || slots.iter().any(Option::is_some) {
            return Err(slots);
        }
        Ok(Self {
            slots,
            head: 0,
            tail: 0,
            len: 0,
            admission: Admission::Open,
            types: core::marker::PhantomData,
        })
    }

    /// Enqueue one whole original owner in arrival order, without allocation.
    /// # Errors
    /// Closed or full FIFO returns the original owner unchanged.
    pub fn push(&mut self, owner: T) -> Result<(), Rejected<T>> {
        if self.closed() {
            return Err(Rejected::Closed(owner));
        }
        if self.len == self.slots.len() {
            return Err(Rejected::Full(owner));
        }
        self.slots[self.tail] = Some(owner);
        self.tail = (self.tail + 1) % self.slots.len();
        self.len += 1;
        Ok(())
    }

    /// Check out the next owner only while receive admission is live.
    #[must_use = "consume the original receive owner outside the FIFO lock"]
    pub fn pop(&mut self) -> Option<T> {
        if self.closed() {
            return None;
        }
        self.remove()
    }

    /// Pause the original FIFO for same-boot recovery. Pending complete
    /// MPDUs can be discarded after joining the checked-out consumer.
    /// A terminally closed queue cannot be paused or reopened.
    #[must_use = "join the exact paused consumer only after success"]
    pub fn pause(&mut self) -> bool {
        if self.admission != Admission::Open {
            return false;
        }
        self.admission = Admission::Paused;
        true
    }

    /// Reopen only an empty paused FIFO after the sole consumer joins.
    /// The caller must establish that join and the same-boot readmission.
    #[must_use = "require successful same-boot readmission"]
    pub fn resume(&mut self) -> bool {
        if self.admission != Admission::Paused || !self.is_empty() {
            return false;
        }
        self.admission = Admission::Open;
        true
    }

    /// Seal admission before joining the sole consumer.
    pub const fn close(&mut self) {
        self.admission = Admission::Closed;
    }

    /// Retire pending owners after closure, outside the FIFO lock.
    #[must_use = "release every original owner before freeing storage"]
    pub fn discard(&mut self) -> Option<T> {
        if !self.closed() {
            return None;
        }
        self.remove()
    }

    fn remove(&mut self) -> Option<T> {
        if self.len == 0 {
            return None;
        }
        let owner = self.slots[self.head].take()?;
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        Some(owner)
    }

    /// Pending complete receive owners.
    #[must_use = "bound process work and retained receive owners"]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether no further receive owners may enter.
    #[must_use = "do not rearm the worker after closure"]
    pub const fn closed(&self) -> bool {
        !matches!(self.admission, Admission::Open)
    }
}
