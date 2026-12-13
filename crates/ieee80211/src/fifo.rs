// SPDX-License-Identifier: GPL-2.0-only
//! Allocation-free owner handoff shared by the native wireless drivers.

/// Fixed-capacity FIFO with explicit item transfer and no allocations.
#[derive(Debug)]
pub struct Fifo<T, S> {
    storage: S,
    head: usize,
    count: usize,
    item: core::marker::PhantomData<T>,
}

impl<T, S: AsRef<[Option<T>]> + AsMut<[Option<T>]>> Fifo<T, S> {
    /// Bind empty, nonzero storage.
    ///
    /// # Errors
    /// Invalid storage is returned unchanged.
    pub fn new(storage: S) -> Result<Self, S> {
        if storage.as_ref().is_empty() || storage.as_ref().iter().any(Option::is_some) {
            return Err(storage);
        }
        Ok(Self {
            storage,
            head: 0,
            count: 0,
            item: core::marker::PhantomData,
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
        self.storage.as_ref().len() - self.count
    }

    /// Append one owner, preserving it if the FIFO is full.
    ///
    /// # Errors
    /// All slots are occupied; the item is returned unchanged.
    pub fn push(&mut self, item: T) -> Result<(), T> {
        self.push_from(item, |item| item)
    }

    /// Construct an owner only after reserving its vacant queue slot.
    /// This lets an ingress transaction leave the original physical
    /// ownership unchanged when no delivery storage remains.
    ///
    /// # Errors
    /// Full queue; returns the unchanged input without invoking the constructor.
    pub fn push_from<I>(&mut self, input: I, make: impl FnOnce(I) -> T) -> Result<(), I> {
        if self.available() == 0 {
            return Err(input);
        }
        let capacity = self.storage.as_ref().len();
        let tail = if self.count >= capacity - self.head {
            self.count - (capacity - self.head)
        } else {
            self.head + self.count
        };
        let slot = &mut self.storage.as_mut()[tail];
        if slot.is_some() {
            return Err(input);
        }
        *slot = Some(make(input));
        self.count += 1;
        Ok(())
    }

    /// Retire the oldest owner, preserving FIFO ordering over wraps.
    pub fn pop(&mut self) -> Option<T> {
        if self.is_empty() {
            return None;
        }
        let item = self.storage.as_mut()[self.head].take()?;
        self.head += 1;
        if self.head == self.storage.as_ref().len() {
            self.head = 0;
        }
        self.count -= 1;
        Some(item)
    }
}

/// Serialize callbacks outside the caller's lock, without a second
/// queue or a lost wakeup between the final pop and producer admission.
///
/// Producers append under their original ingress serialization. Exactly
/// the producer receiving true from `push` owns the drain until `take_next` returns
/// None. Both operations must use the same external lock.
#[derive(Debug)]
pub struct Serial<T, S> {
    fifo: Fifo<T, S>,
    draining: bool,
}

impl<T, S: AsRef<[Option<T>]> + AsMut<[Option<T>]>> Serial<T, S> {
    /// Start with empty original storage.
    ///
    /// # Errors
    /// Invalid storage is returned unchanged.
    pub fn new(storage: S) -> Result<Self, S> {
        Ok(Self {
            fifo: Fifo::new(storage)?,
            draining: false,
        })
    }

    /// Remaining capacity before accepting another original owner.
    #[must_use = "check capacity before accepting an original owner"]
    pub fn available(&self) -> usize {
        self.fifo.available()
    }

    /// No pending item or active drain callback.
    #[must_use = "establish actual callback or queue retirement"]
    pub const fn joined(&self) -> bool {
        !self.draining && self.fifo.is_empty()
    }

    /// Enqueue one owner. True transfers the unique drainer responsibility
    /// to this caller; false leaves it with the current drainer.
    ///
    /// # Errors
    /// Full queue; returns the original item unchanged.
    pub fn push(&mut self, item: T) -> Result<bool, T> {
        self.push_from(item, |item| item)
    }

    /// Enqueue only after successfully reserving a delivery slot. The
    /// constructor can then safely consume the original physical owner.
    ///
    /// # Errors
    /// Full queue; returns the unchanged input without invoking the constructor.
    pub fn push_from<I>(&mut self, input: I, make: impl FnOnce(I) -> T) -> Result<bool, I> {
        self.fifo.push_from(input, make)?;
        let start = !self.draining;
        self.draining = true;
        Ok(start)
    }

    /// Only the original drainer calls this. Releasing its responsibility
    /// when the queue is empty is atomic with respect to the next enqueue.
    pub fn take_next(&mut self) -> Option<T> {
        if !self.draining {
            return None;
        }
        let next = self.fifo.pop();
        if next.is_none() {
            self.draining = false;
        }
        next
    }
}
