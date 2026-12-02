// SPDX-License-Identifier: GPL-2.0-only
//! Shared caller-owned descriptor slots and FIFO free-list ownership.
//! RX and TX consume different terminal evidence but share the same
//! reservation, publication and quiesced drain mechanics.

use crate::{
    cookie::{COOKIE_PAGES, Cookie, SPT_ENTRIES},
    platform_lifecycle::Quiesced,
    transport::BootIdentity,
};
use core::mem::{ManuallyDrop, replace};
use core::num::{NonZeroU16, NonZeroU64};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidGeometry,
    OccupiedStorage,
    Exhausted,
    SerialExhausted,
    WrongBoot,
    WrongPool,
    StaleReservation,
    NotPublished,
    OwnerUnavailable,
    OccupiedOutput,
    Inactive,
}

#[derive(Debug)]
enum State<T> {
    Free {
        next: Option<usize>,
    },
    Prepared {
        serial: NonZeroU64,
        owner: T,
    },
    Published {
        serial: NonZeroU64,
        owner: ManuallyDrop<T>,
    },
}

/// Caller-allocated slot storage. A published owner is deliberately not
/// implicitly dropped: hardware may still have its DMA mapping.
#[derive(Debug)]
pub struct Slot<T> {
    state: State<T>,
}

impl<T> Slot<T> {
    #[must_use = "initialize caller-owned pool storage"]
    pub const fn vacant() -> Self {
        Self {
            state: State::Free { next: None },
        }
    }
}

/// Host-only identity; the wire cookie itself has no allocation serial.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Identity {
    pub boot: BootIdentity,
    pub cookie: Cookie,
    pub serial: NonZeroU64,
}

#[derive(Debug)]
#[must_use = "publish or cancel the prepared descriptor owner"]
pub struct Reservation {
    identity: Identity,
}

impl Reservation {
    #[must_use = "use the cookie in the ring descriptor"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }
}

#[derive(Debug)]
pub struct ReserveError<T> {
    pub reason: Error,
    pub owner: T,
}

#[derive(Debug)]
pub struct ReservationError {
    pub reason: Error,
    pub reservation: Reservation,
}

/// One descriptor pool occupies consecutive full SPT pages.
///
/// Distinct pools
/// in an epoch must have disjoint cookie ranges; the device configures them
/// once, before publication. FIFO reuse matches the C driver's free lists.
#[derive(Debug)]
pub struct Pool<'a, T> {
    boot: BootIdentity,
    first_page: u16,
    slots: &'a mut [Slot<T>],
    head: Option<usize>,
    tail: Option<usize>,
    free: usize,
    last_serial: u64,
    retired: bool,
}

impl<'a, T> Pool<'a, T> {
    /// Initialize a fresh pool using vacant caller storage.
    ///
    /// # Errors
    /// Requires a positive integral number of SPT pages, fitting the wire
    /// page range, and no outstanding owners.
    pub fn new(
        boot: BootIdentity,
        layout: Layout,
        pool: u16,
        slots: &'a mut [Slot<T>],
    ) -> Result<Self, Error> {
        let first_page = layout.first_page(pool)?;
        if slots.len() != layout.slots_per_pool() {
            return Err(Error::InvalidGeometry);
        }
        if slots
            .iter()
            .any(|slot| !matches!(slot.state, State::Free { .. }))
        {
            return Err(Error::OccupiedStorage);
        }
        let count = slots.len();
        for (index, slot) in slots.iter_mut().enumerate() {
            slot.state = State::Free {
                next: (index + 1 < count).then_some(index + 1),
            };
        }
        Ok(Self {
            boot,
            first_page,
            slots,
            head: Some(0),
            tail: Some(count - 1),
            free: count,
            last_serial: 0,
            retired: false,
        })
    }

    #[must_use = "bind packet ownership to the device boot"]
    pub const fn boot_identity(&self) -> BootIdentity {
        self.boot
    }

    #[must_use = "check available descriptor owners"]
    pub const fn free(&self) -> usize {
        self.free
    }

    fn index(&self, cookie: Cookie) -> Result<usize, Error> {
        let page = cookie
            .page()
            .checked_sub(self.first_page)
            .ok_or(Error::WrongPool)?;
        let index = usize::from(page) * usize::from(SPT_ENTRIES) + usize::from(cookie.entry());
        if index >= self.slots.len() {
            return Err(Error::WrongPool);
        }
        Ok(index)
    }

    fn cookie(&self, index: usize) -> Result<Cookie, Error> {
        let page_size = usize::from(SPT_ENTRIES);
        let page = u16::try_from(index / page_size).map_err(|_| Error::InvalidGeometry)?;
        let entry = u16::try_from(index % page_size).map_err(|_| Error::InvalidGeometry)?;
        Cookie::new(self.first_page + page, entry).map_err(|_| Error::InvalidGeometry)
    }

    /// Reserve an owner before ring publication. Failure returns the owner.
    ///
    /// # Errors
    /// Rejects exhausted slots or exhausted host allocation serials.
    pub fn reserve(&mut self, owner: T) -> Result<Reservation, ReserveError<T>> {
        if self.retired {
            return Err(ReserveError {
                reason: Error::Inactive,
                owner,
            });
        }
        let Some(index) = self.head else {
            return Err(ReserveError {
                reason: Error::Exhausted,
                owner,
            });
        };
        let Some(serial) = self.last_serial.checked_add(1).and_then(NonZeroU64::new) else {
            return Err(ReserveError {
                reason: Error::SerialExhausted,
                owner,
            });
        };
        let cookie = match self.cookie(index) {
            Ok(cookie) => cookie,
            Err(reason) => return Err(ReserveError { reason, owner }),
        };
        let State::Free { next } = self.slots[index].state else {
            return Err(ReserveError {
                reason: Error::OccupiedStorage,
                owner,
            });
        };
        self.head = next;
        if next.is_none() {
            self.tail = None;
        }
        self.free -= 1;
        self.last_serial = serial.get();
        self.slots[index].state = State::Prepared { serial, owner };
        Ok(Reservation {
            identity: Identity {
                boot: self.boot,
                cookie,
                serial,
            },
        })
    }

    fn prepared_index(&self, reservation: &Reservation) -> Result<usize, Error> {
        if self.retired {
            return Err(Error::Inactive);
        }
        if reservation.identity.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let index = self.index(reservation.identity.cookie)?;
        if !matches!(self.slots[index].state, State::Prepared { serial, .. } if serial == reservation.identity.serial)
        {
            return Err(Error::StaleReservation);
        }
        Ok(index)
    }

    /// Install published state before ringing the producer doorbell.
    ///
    /// # Errors
    /// On mismatch, retains the owner and returns the original reservation.
    pub fn publish(&mut self, reservation: Reservation) -> Result<Identity, ReservationError> {
        let index = match self.prepared_index(&reservation) {
            Ok(index) => index,
            Err(reason) => {
                return Err(ReservationError {
                    reason,
                    reservation,
                });
            }
        };
        let state = replace(&mut self.slots[index].state, State::Free { next: None });
        if let State::Prepared { serial, owner } = state {
            self.slots[index].state = State::Published {
                serial,
                owner: ManuallyDrop::new(owner),
            };
            Ok(reservation.identity)
        } else {
            self.slots[index].state = state;
            Err(ReservationError {
                reason: Error::StaleReservation,
                reservation,
            })
        }
    }

    fn append_free(&mut self, index: usize) {
        self.slots[index].state = State::Free { next: None };
        if let Some(tail) = self.tail {
            self.slots[tail].state = State::Free { next: Some(index) };
        } else {
            self.head = Some(index);
        }
        self.tail = Some(index);
        self.free += 1;
    }

    /// Cancel only an unpublished reservation, returning its original owner.
    ///
    /// # Errors
    /// On mismatch, retains the owner and returns the reservation unchanged.
    pub fn cancel(&mut self, reservation: Reservation) -> Result<T, ReservationError> {
        let index = match self.prepared_index(&reservation) {
            Ok(index) => index,
            Err(reason) => {
                return Err(ReservationError {
                    reason,
                    reservation,
                });
            }
        };
        let state = replace(&mut self.slots[index].state, State::Free { next: None });
        if let State::Prepared { owner, .. } = state {
            self.append_free(index);
            Ok(owner)
        } else {
            self.slots[index].state = state;
            Err(ReservationError {
                reason: Error::StaleReservation,
                reservation,
            })
        }
    }

    pub(crate) const fn boot(&self) -> BootIdentity {
        self.boot
    }

    pub(crate) fn check_published(
        &self,
        boot: BootIdentity,
        cookie: Cookie,
        eligible: impl FnOnce(&T) -> bool,
    ) -> Result<usize, Error> {
        if self.retired {
            return Err(Error::Inactive);
        }
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let index = self.index(cookie)?;
        let State::Published { owner, .. } = &self.slots[index].state else {
            return Err(Error::NotPublished);
        };
        if !eligible(owner) {
            return Err(Error::OwnerUnavailable);
        }
        Ok(index)
    }

    /// Transfer a published owner after the protocol-specific terminal evidence
    /// has been checked by the RX or TX adapter.
    pub(crate) fn claim_published(
        &mut self,
        boot: BootIdentity,
        cookie: Cookie,
        eligible: impl FnOnce(&T) -> bool,
    ) -> Result<(Identity, T), Error> {
        let index = self.check_published(boot, cookie, eligible)?;
        let state = replace(&mut self.slots[index].state, State::Free { next: None });
        if let State::Published { serial, owner } = state {
            self.append_free(index);
            Ok((
                Identity {
                    boot,
                    cookie,
                    serial,
                },
                ManuallyDrop::into_inner(owner),
            ))
        } else {
            self.slots[index].state = state;
            Err(Error::NotPublished)
        }
    }

    pub(crate) fn preflight(&self, count: u32) -> Result<(), Error> {
        if self.retired {
            return Err(Error::Inactive);
        }
        if u64::from(count) > self.free as u64 {
            return Err(Error::Exhausted);
        }
        if self.last_serial.checked_add(u64::from(count)).is_none() {
            return Err(Error::SerialExhausted);
        }
        Ok(())
    }

    /// Undo a reservation armed inside a transaction whose head was never
    /// published. This is private: a hardware-visible owner is never
    /// cancellable by the submission path.
    pub(crate) fn retract(&mut self, identity: Identity) -> Result<T, Error> {
        if self.retired {
            return Err(Error::Inactive);
        }
        if identity.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let index = self.index(identity.cookie)?;
        let serial = match &self.slots[index].state {
            State::Prepared { serial, .. } | State::Published { serial, .. } => *serial,
            State::Free { .. } => return Err(Error::StaleReservation),
        };
        if serial != identity.serial {
            return Err(Error::StaleReservation);
        }
        let state = replace(&mut self.slots[index].state, State::Free { next: None });
        let owner = match state {
            State::Prepared { owner, .. } => owner,
            State::Published { owner, .. } => ManuallyDrop::into_inner(owner),
            State::Free { .. } => {
                self.slots[index].state = state;
                return Err(Error::StaleReservation);
            }
        };
        self.append_free(index);
        Ok(owner)
    }

    /// Drain one owner only after the external device lifecycle has actually
    /// quiesced DMA, command rings and all completion producers. A matching
    /// boot value alone is not proof of quiescence. Discard old reservations
    /// and do not recreate a pool in that epoch.
    ///
    /// # Errors
    /// Rejects a wrong epoch or cookie outside this pool.
    pub fn drain_quiesced(&mut self, proof: &Quiesced, cookie: Cookie) -> Result<Option<T>, Error> {
        if !proof.contains(self.boot) {
            return Err(Error::WrongBoot);
        }
        let index = self.index(cookie)?;
        self.retired = true;
        let state = replace(&mut self.slots[index].state, State::Free { next: None });
        let owner = match state {
            State::Prepared { owner, .. } => owner,
            State::Published { owner, .. } => ManuallyDrop::into_inner(owner),
            State::Free { .. } => {
                self.slots[index].state = state;
                return Ok(None);
            }
        };
        self.append_free(index);
        Ok(Some(owner))
    }
}

/// Shared hardware pool geometry, allowing completion routing by cookie
/// without reading any packet owner or taking any pool lock.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout {
    first_page: u16,
    pages_per_pool: NonZeroU16,
    pools: NonZeroU16,
}

impl Layout {
    /// # Errors
    /// Rejects layouts extending beyond the primary-page wire field.
    pub const fn new(
        first_page: u16,
        pages_per_pool: NonZeroU16,
        pools: NonZeroU16,
    ) -> Result<Self, Error> {
        if first_page as u32 + pages_per_pool.get() as u32 * pools.get() as u32
            > COOKIE_PAGES as u32
        {
            return Err(Error::InvalidGeometry);
        }
        Ok(Self {
            first_page,
            pages_per_pool,
            pools,
        })
    }

    /// # Errors
    /// Rejects a cookie outside the pool range.
    pub const fn pool(self, cookie: Cookie) -> Result<u16, Error> {
        let Some(relative) = cookie.page().checked_sub(self.first_page) else {
            return Err(Error::WrongPool);
        };
        let pool = relative / self.pages_per_pool.get();
        if pool >= self.pools.get() {
            return Err(Error::WrongPool);
        }
        Ok(pool)
    }

    /// # Errors
    /// Rejects a nonexistent pool.
    pub const fn first_page(self, pool: u16) -> Result<u16, Error> {
        if pool >= self.pools.get() {
            return Err(Error::WrongPool);
        }
        Ok(self.first_page + pool * self.pages_per_pool.get())
    }

    #[must_use = "allocate the exact slot count per pool"]
    pub const fn slots_per_pool(self) -> usize {
        self.pages_per_pool.get() as usize * SPT_ENTRIES as usize
    }
}
