// SPDX-License-Identifier: GPL-2.0-only
//! Native TX token ownership, independent of WFDMA descriptor ownership.
//!
//! The metadata (TXD+TXP), payload mappings, packet and original accounting
//! owner survive until BOTH the WFDMA consumer and firmware token-free
//! indication have been observed. Neither observation alone retires them.
//! A published owner is deliberately retained on accidental destruction.

use core::mem::{ManuallyDrop, replace};

use crate::{pci::TX_TOKEN_COUNT, session::Epoch, txfree::Release};

/// Host-only identity for one allocation of a firmware token. The hardware
/// receives only the ID; WFDMA's CPU metadata retains the full ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    epoch: Epoch,
    id: u16,
    serial: u64,
}

impl Ticket {
    /// Wire token ID used in the hardware TX pointer record.
    #[must_use = "encode the reserved ID in TXP"]
    pub const fn id(self) -> u16 {
        self.id
    }

    /// Epoch containing this allocation.
    #[must_use = "reject ownership evidence from an old device generation"]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }
}

#[derive(Debug)]
enum State<T> {
    Free {
        next: Option<u16>,
    },
    Prepared {
        ticket: Ticket,
        owner: T,
    },
    Published {
        ticket: Ticket,
        owner: ManuallyDrop<T>,
        dma: bool,
        firmware: Option<Release>,
    },
}

/// Caller-allocated metadata slot. Never drop a live published mapping.
#[derive(Debug)]
pub struct Slot<T>(State<T>);

impl<T> Slot<T> {
    /// Initialize CPU storage before creating the token pool.
    #[must_use = "allocate vacant token storage"]
    pub const fn vacant() -> Self {
        Self(State::Free { next: None })
    }
}

/// Stable caller-owned token metadata storage.
pub trait Storage {
    /// Original resource and accounting owner of one transmission.
    type Owner;

    /// Inspect the full fixed slot extent.
    fn slots(&self) -> &[Slot<Self::Owner>];
    /// Mutate the same stable slot extent.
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

/// Rejected token allocation or ownership transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Storage must be nonempty, vacant and fit the hardware inventory.
    Storage,
    /// Every configured token is currently occupied.
    Full,
    /// Host allocation serial cannot advance without wrapping.
    Exhausted,
    /// Evidence belongs to another device epoch.
    WrongEpoch,
    /// Host ticket does not match the currently allocated slot.
    Stale,
    /// Transition requires a prepared, never-published slot.
    NotPrepared,
    /// Token has not been published.
    NotPublished,
    /// The same WFDMA completion was already observed.
    DuplicateDma,
    /// Pool admission is closed, or a drain was requested before fencing.
    Inactive,
}

/// Reserve failure distinguishes pool pressure from resource preparation.
#[derive(Debug, Eq, PartialEq)]
pub enum ReserveError<E> {
    /// No slot was reserved.
    Pool(Error),
    /// The token-dependent builder failed; the free list is unchanged.
    Prepare(E),
}

/// Terminal owner transfer with both original completion identities.
#[derive(Debug, Eq, PartialEq)]
pub struct Completion<T> {
    /// Original host allocation identity.
    pub ticket: Ticket,
    /// Raw firmware-free indication, including station-pair context.
    pub firmware: Release,
    /// Original packet, mappings and accounting state.
    pub owner: T,
}

/// Result of applying one firmware-free indication.
#[derive(Debug, Eq, PartialEq)]
pub enum FirmwareProgress<T> {
    /// No currently allocated published token exists at the wire ID.
    Unknown,
    /// Already acknowledged by firmware, still waiting for WFDMA.
    Duplicate,
    /// First firmware completion; WFDMA ownership is still outstanding.
    Pending,
    /// Both independent completions observed.
    Complete(Completion<T>),
}

/// Caller-owned fixed inventory with O(1) FIFO allocation and reuse.
///
/// The firmware wire ID lacks an allocation serial: after both completions
/// and reuse, hardware must not emit a duplicate terminal indication for
/// the previous packet. Fence old RX queues before changing epochs.
#[derive(Debug)]
pub struct Pool<S> {
    epoch: Epoch,
    storage: S,
    head: Option<u16>,
    tail: Option<u16>,
    free: usize,
    serial: u64,
    draining: bool,
    drain_cursor: usize,
}

impl<S: Storage> Pool<S> {
    /// Initialize vacant caller storage. Smaller inventories are permitted,
    /// but no ID outside the MT7925 hardware inventory can be allocated.
    ///
    /// # Errors
    /// Invalid extent or occupied storage; returns the original storage.
    pub fn new(epoch: Epoch, mut storage: S) -> Result<Self, (Error, S)> {
        let count = storage.slots().len();
        let Ok(count16) = u16::try_from(count) else {
            return Err((Error::Storage, storage));
        };
        if count16 == 0
            || count16 > TX_TOKEN_COUNT
            || storage
                .slots()
                .iter()
                .any(|slot| !matches!(slot.0, State::Free { .. }))
        {
            return Err((Error::Storage, storage));
        }
        for (id, slot) in (0..count16).zip(storage.slots_mut()) {
            slot.0 = State::Free {
                next: (id + 1 < count16).then_some(id + 1),
            };
        }
        Ok(Self {
            epoch,
            storage,
            head: Some(0),
            tail: Some(count16 - 1),
            free: count,
            serial: 0,
            draining: false,
            drain_cursor: 0,
        })
    }

    /// Pool's device generation.
    #[must_use = "bind the pool and completion queues to one epoch"]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Number of immediately allocatable IDs.
    #[must_use = "apply backpressure before resource preparation"]
    pub const fn available(&self) -> usize {
        if self.draining { 0 } else { self.free }
    }

    /// Number of prepared or published owners.
    #[must_use = "retire all occupied tokens before dropping the pool"]
    pub fn occupied(&self) -> usize {
        self.storage.slots().len() - self.free
    }

    /// Reserve an ID and prepare resources using that exact wire token.
    /// The builder is invoked only after confirming a free ID and serial.
    ///
    /// # Errors
    /// Admission closed, no free slot, serial exhaustion or builder failure.
    pub fn reserve_with<R, E>(
        &mut self,
        build: impl FnOnce(u16) -> Result<(S::Owner, R), E>,
    ) -> Result<(Ticket, R), ReserveError<E>> {
        if self.draining {
            return Err(ReserveError::Pool(Error::Inactive));
        }
        let id = self.head.ok_or(ReserveError::Pool(Error::Full))?;
        let serial = self
            .serial
            .checked_add(1)
            .ok_or(ReserveError::Pool(Error::Exhausted))?;
        let State::Free { next } = self.storage.slots()[usize::from(id)].0 else {
            return Err(ReserveError::Pool(Error::Storage));
        };
        let (owner, result) = build(id).map_err(ReserveError::Prepare)?;
        let ticket = Ticket {
            epoch: self.epoch,
            id,
            serial,
        };
        self.storage.slots_mut()[usize::from(id)].0 = State::Prepared { ticket, owner };
        self.head = next;
        if next.is_none() {
            self.tail = None;
        }
        self.serial = serial;
        self.free -= 1;
        Ok((ticket, result))
    }

    fn check(&self, ticket: Ticket) -> Result<usize, Error> {
        if self.draining {
            return Err(Error::Inactive);
        }
        if ticket.epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        let index = usize::from(ticket.id);
        match self.storage.slots().get(index).map(|slot| &slot.0) {
            Some(
                State::Prepared {
                    ticket: current, ..
                }
                | State::Published {
                    ticket: current, ..
                },
            ) if *current == ticket => Ok(index),
            _ => Err(Error::Stale),
        }
    }

    fn append_free(&mut self, id: u16) {
        self.storage.slots_mut()[usize::from(id)].0 = State::Free { next: None };
        if let Some(tail) = self.tail {
            self.storage.slots_mut()[usize::from(tail)].0 = State::Free { next: Some(id) };
        } else {
            self.head = Some(id);
        }
        self.tail = Some(id);
        self.free += 1;
    }

    /// Return a never-published reservation intact.
    ///
    /// # Errors
    /// Stale ticket, closed epoch, or already-published owner.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<S::Owner, Error> {
        let index = self.check(ticket)?;
        let slot = &mut self.storage.slots_mut()[index].0;
        if !matches!(slot, State::Prepared { .. }) {
            return Err(Error::NotPrepared);
        }
        let State::Prepared { owner, .. } = replace(slot, State::Free { next: None }) else {
            return Err(Error::Storage);
        };
        self.append_free(ticket.id);
        Ok(owner)
    }

    pub(crate) fn check_prepared(&self, ticket: Ticket) -> Result<(), Error> {
        let index = self.check(ticket)?;
        if matches!(self.storage.slots()[index].0, State::Prepared { .. }) {
            Ok(())
        } else {
            Err(Error::NotPrepared)
        }
    }

    pub(crate) fn prepared_owner(&self, ticket: Ticket) -> Result<&S::Owner, Error> {
        let index = self.check(ticket)?;
        match &self.storage.slots()[index].0 {
            State::Prepared { owner, .. } => Ok(owner),
            _ => Err(Error::NotPrepared),
        }
    }

    /// Mark a reservation firmware-visible before the doorbell. This is
    /// fail-retentive if the subsequent doorbell is ambiguous.
    ///
    /// # Errors
    /// Stale ticket, closed epoch, or already-published owner.
    pub fn publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        self.check_prepared(ticket)?;
        let slot = &mut self.storage.slots_mut()[usize::from(ticket.id)].0;
        let State::Prepared { owner, .. } = replace(slot, State::Free { next: None }) else {
            return Err(Error::Storage);
        };
        *slot = State::Published {
            ticket,
            owner: ManuallyDrop::new(owner),
            dma: false,
            firmware: None,
        };
        Ok(())
    }

    /// Called only by the exclusive ring composer after a definite
    /// pre-doorbell failure; no device exposure has occurred.
    pub(crate) fn undo_publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        let index = self.check(ticket)?;
        let slot = &mut self.storage.slots_mut()[index].0;
        if !matches!(
            slot,
            State::Published {
                dma: false,
                firmware: None,
                ..
            }
        ) {
            return Err(Error::NotPublished);
        }
        let State::Published { owner, .. } = replace(slot, State::Free { next: None }) else {
            return Err(Error::Storage);
        };
        *slot = State::Prepared {
            ticket,
            owner: ManuallyDrop::into_inner(owner),
        };
        Ok(())
    }

    fn complete(&mut self, id: u16) -> Option<Completion<S::Owner>> {
        let slot = &mut self.storage.slots_mut()[usize::from(id)].0;
        if !matches!(
            slot,
            State::Published {
                dma: true,
                firmware: Some(_),
                ..
            }
        ) {
            return None;
        }
        let State::Published {
            ticket,
            owner,
            firmware: Some(firmware),
            ..
        } = replace(slot, State::Free { next: None })
        else {
            return None;
        };
        self.append_free(id);
        Some(Completion {
            ticket,
            firmware,
            owner: ManuallyDrop::into_inner(owner),
        })
    }

    /// Apply WFDMA consumer evidence carrying the original host ticket.
    ///
    /// # Errors
    /// Stale or unpublished ticket, duplicate DMA evidence, or closed epoch.
    pub fn dma_done(&mut self, ticket: Ticket) -> Result<Option<Completion<S::Owner>>, Error> {
        let index = self.check(ticket)?;
        let State::Published { dma, .. } = &mut self.storage.slots_mut()[index].0 else {
            return Err(Error::NotPublished);
        };
        if *dma {
            return Err(Error::DuplicateDma);
        }
        *dma = true;
        Ok(self.complete(ticket.id))
    }

    /// Apply a raw firmware terminal indication in this epoch.
    ///
    /// # Errors
    /// Wrong epoch, closed pool or a firmware ID naming a never-published
    /// reservation. Unknown/duplicate IDs do not release an owner.
    pub fn firmware_free(
        &mut self,
        epoch: Epoch,
        release: Release,
    ) -> Result<FirmwareProgress<S::Owner>, Error> {
        self.firmware_free_observed(epoch, release, |_| {})
    }

    /// Apply a terminal indication and inspect the original owner exactly
    /// once, before it can leave the pool. Unknown and duplicate indications
    /// never invoke the observer, including when WFDMA completed first.
    ///
    /// # Errors
    /// Same ownership errors as `firmware_free`.
    pub fn firmware_free_observed(
        &mut self,
        epoch: Epoch,
        release: Release,
        observe: impl FnOnce(&S::Owner),
    ) -> Result<FirmwareProgress<S::Owner>, Error> {
        if self.draining {
            return Err(Error::Inactive);
        }
        if epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        let Some(slot) = self.storage.slots_mut().get_mut(usize::from(release.id)) else {
            return Ok(FirmwareProgress::Unknown);
        };
        match &mut slot.0 {
            State::Free { .. } => return Ok(FirmwareProgress::Unknown),
            State::Prepared { .. } => return Err(Error::NotPublished),
            State::Published {
                owner, firmware, ..
            } => {
                if firmware.is_some() {
                    return Ok(FirmwareProgress::Duplicate);
                }
                observe(owner);
                *firmware = Some(release);
            }
        }
        Ok(self
            .complete(release.id)
            .map_or(FirmwareProgress::Pending, FirmwareProgress::Complete))
    }

    /// Close all ownership transitions after an actual external device fence.
    ///
    /// # Errors
    /// The supplied fence belongs to another epoch.
    pub fn begin_drain_after_fence(&mut self, epoch: Epoch) -> Result<(), Error> {
        if epoch != self.epoch {
            return Err(Error::WrongEpoch);
        }
        self.draining = true;
        Ok(())
    }

    /// Drain exactly one remaining owner, including ambiguous publication.
    ///
    /// # Errors
    /// A matching external fence has not been established.
    pub fn drain_next(&mut self) -> Result<Option<S::Owner>, Error> {
        if !self.draining {
            return Err(Error::Inactive);
        }
        while let Some(slot) = self.storage.slots_mut().get_mut(self.drain_cursor) {
            self.drain_cursor += 1;
            if matches!(slot.0, State::Free { .. }) {
                continue;
            }
            let state = replace(&mut slot.0, State::Free { next: None });
            self.free += 1;
            return Ok(match state {
                State::Prepared { owner, .. } => Some(owner),
                State::Published { owner, .. } => Some(ManuallyDrop::into_inner(owner)),
                State::Free { .. } => None,
            });
        }
        Ok(None)
    }

    /// Return the original storage after all owners were fenced and drained.
    ///
    /// # Errors
    /// Pool is not draining or still owns resources; returns the pool intact.
    pub fn into_storage_after_drain(self) -> Result<S, Self> {
        if !self.draining || self.occupied() != 0 {
            return Err(self);
        }
        Ok(self.storage)
    }
}
