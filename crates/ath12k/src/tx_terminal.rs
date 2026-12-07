// SPDX-License-Identifier: GPL-2.0-only
//! Bounded deferred physical terminal ownership, independent of kernel locks.
//!
//! Each original packet reserves a credit before it can enter hardware.
//! The producer moves the terminal owner into that credit without allocation;
//! a process-context consumer can join the original shared accounting outside
//! the producer lock. A checked-out head retains its capacity and FIFO position.

use core::{num::NonZeroU64, ops::DerefMut};

use crate::transport::BootIdentity;

/// Terminal ingress failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Capacity exhausted, sealed admission, or a head already joining.
    Busy,
    /// Original slot or boot no longer matches.
    Stale,
    /// Serial exhausted; do not reuse an old credit.
    Exhausted,
}

/// Original non-reusable credit. A recycled index alone never grants access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Credit {
    boot: BootIdentity,
    index: usize,
    serial: NonZeroU64,
}

impl Credit {
    /// Original physical boot.
    #[must_use = "compare the physical owner against its terminal credit"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }
}

#[derive(Debug)]
enum State<T> {
    Free,
    Reserved,
    Ready(T),
    Joining,
}

/// Caller-allocated terminal storage.
#[derive(Debug)]
pub struct Slot<T> {
    serial: Option<NonZeroU64>,
    next: Option<usize>,
    state: State<T>,
}

impl<T> Slot<T> {
    /// Empty initial slot.
    pub const EMPTY: Self = Self {
        serial: None,
        next: None,
        state: State::Free,
    };
}

/// Rejected owner, not a reconstruction or dropped packet.
#[derive(Debug)]
pub struct Rejected<T> {
    /// Exact rejection reason.
    pub reason: Error,
    /// Original owner retained intact.
    pub owner: T,
}

/// Original FIFO head checked out to the consumer. Its slot cannot be
/// recycled until this exact owner is finished or restored.
#[derive(Debug)]
#[must_use = "finish or restore the original terminal owner"]
pub struct Taken<T> {
    credit: Credit,
    owner: T,
}

impl<T> Taken<T> {
    /// Borrow the original owner for external accounting and notification.
    pub const fn owner_mut(&mut self) -> &mut T {
        &mut self.owner
    }
}

/// One physical boot's terminal owner pool. All transitions are O(1).
#[derive(Debug)]
pub struct Pool<T, S> {
    boot: BootIdentity,
    slots: S,
    free: Option<usize>,
    first: Option<usize>,
    last: Option<usize>,
    serial: u64,
    outstanding: usize,
    joining: bool,
    sealed: bool,
    types: core::marker::PhantomData<T>,
}

impl<T, S: DerefMut<Target = [Slot<T>]>> Pool<T, S> {
    /// Initialize private empty storage.
    ///
    /// # Errors
    /// Empty or occupied storage is returned intact.
    pub fn new(boot: BootIdentity, mut slots: S) -> Result<Self, S> {
        if slots.is_empty() || slots.iter().any(|slot| !matches!(slot.state, State::Free)) {
            return Err(slots);
        }
        let count = slots.len();
        for (index, slot) in slots.iter_mut().enumerate() {
            slot.next = (index + 1 < count).then_some(index + 1);
            slot.serial = None;
        }
        Ok(Self {
            boot,
            slots,
            free: Some(0),
            first: None,
            last: None,
            serial: 0,
            outstanding: 0,
            joining: false,
            sealed: false,
            types: core::marker::PhantomData,
        })
    }

    fn slot(&self, credit: Credit) -> Result<&Slot<T>, Error> {
        if credit.boot != self.boot {
            return Err(Error::Stale);
        }
        self.slots
            .get(credit.index)
            .filter(|slot| slot.serial == Some(credit.serial))
            .ok_or(Error::Stale)
    }

    /// Reserve bounded capacity before physical publication.
    ///
    /// # Errors
    /// Sealed admission, exhausted slots or exhausted serial.
    pub fn reserve(&mut self) -> Result<Credit, Error> {
        if self.sealed {
            return Err(Error::Busy);
        }
        let index = self.free.ok_or(Error::Busy)?;
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = serial.get();
        let slot = &mut self.slots[index];
        self.free = slot.next.take();
        slot.serial = Some(serial);
        slot.state = State::Reserved;
        self.outstanding += 1;
        Ok(Credit {
            boot: self.boot,
            index,
            serial,
        })
    }

    fn release(&mut self, credit: Credit) {
        let slot = &mut self.slots[credit.index];
        slot.serial = None;
        slot.state = State::Free;
        slot.next = self.free;
        self.free = Some(credit.index);
        self.outstanding -= 1;
    }

    /// Verify a physical owner can enter the original terminal slot.
    #[must_use = "validate before removing the physical cookie owner"]
    pub fn reserved(&self, credit: Credit) -> bool {
        self.slot(credit)
            .is_ok_and(|slot| matches!(slot.state, State::Reserved))
    }

    /// Release a definitely private, never-visible attempt.
    ///
    /// # Errors
    /// Foreign or already delivered credit.
    pub fn cancel(&mut self, credit: Credit) -> Result<(), Error> {
        if !self.reserved(credit) {
            return Err(Error::Stale);
        }
        self.release(credit);
        Ok(())
    }

    /// Enqueue actual physical terminal ownership. Already reserved credits
    /// remain valid after sealing, including fenced cancellation.
    ///
    /// # Errors
    /// Foreign or duplicate credit returns the exact owner.
    pub fn ready(&mut self, credit: Credit, owner: T) -> Result<(), Rejected<T>> {
        if !self.reserved(credit) {
            return Err(Rejected {
                reason: Error::Stale,
                owner,
            });
        }
        self.slots[credit.index].state = State::Ready(owner);
        if let Some(last) = self.last {
            self.slots[last].next = Some(credit.index);
        } else {
            self.first = Some(credit.index);
        }
        self.last = Some(credit.index);
        Ok(())
    }

    /// Check out the oldest terminal, retaining its exact capacity and
    /// position while the consumer performs external work.
    ///
    /// # Errors
    /// Another consumer is joining or storage is inconsistent.
    pub fn take(&mut self) -> Result<Option<Taken<T>>, Error> {
        if self.joining {
            return Err(Error::Busy);
        }
        let Some(index) = self.first else {
            return Ok(None);
        };
        let slot = &mut self.slots[index];
        let serial = slot.serial.ok_or(Error::Stale)?;
        if !matches!(slot.state, State::Ready(_)) {
            return Err(Error::Stale);
        }
        let State::Ready(owner) = core::mem::replace(&mut slot.state, State::Joining) else {
            return Err(Error::Stale);
        };
        self.joining = true;
        Ok(Some(Taken {
            credit: Credit {
                boot: self.boot,
                index,
                serial,
            },
            owner,
        }))
    }

    fn checked_out(&self, credit: Credit) -> bool {
        self.joining
            && self.first == Some(credit.index)
            && self
                .slot(credit)
                .is_ok_and(|slot| matches!(slot.state, State::Joining))
    }

    /// Restore the original checked-out owner at the FIFO head after
    /// external accounting rejects or requires a retry.
    ///
    /// # Errors
    /// Foreign checkout returns the original owner.
    pub fn retry(&mut self, taken: Taken<T>) -> Result<(), Rejected<Taken<T>>> {
        if !self.checked_out(taken.credit) {
            return Err(Rejected {
                reason: Error::Stale,
                owner: taken,
            });
        }
        self.slots[taken.credit.index].state = State::Ready(taken.owner);
        self.joining = false;
        Ok(())
    }

    /// Complete the exact joined owner. Return it for disposal outside the
    /// producer lock, then allow its slot to be reused.
    ///
    /// # Errors
    /// Foreign checkout returns the original owner.
    pub fn finish(&mut self, taken: Taken<T>) -> Result<T, Rejected<Taken<T>>> {
        if !self.checked_out(taken.credit) {
            return Err(Rejected {
                reason: Error::Stale,
                owner: taken,
            });
        }
        self.first = self.slots[taken.credit.index].next.take();
        if self.first.is_none() {
            self.last = None;
        }
        self.release(taken.credit);
        self.joining = false;
        Ok(taken.owner)
    }

    /// Whether a consumer can make progress.
    #[must_use = "schedule the terminal worker only when a head is available"]
    pub const fn has_ready(&self) -> bool {
        self.first.is_some() && !self.joining
    }

    /// Stop new admission without discarding already accepted owners.
    pub const fn seal(&mut self) {
        self.sealed = true;
    }

    /// All original credits joined or definitely canceled.
    #[must_use = "do not retire the pool while any original owner remains"]
    pub const fn drained(&self) -> bool {
        self.sealed && self.outstanding == 0 && !self.joining
    }
}
