// SPDX-License-Identifier: GPL-2.0-only
//! Shared caller-owned descriptor slots and FIFO free-list ownership.
//! RX and TX consume different terminal evidence but share the same
//! reservation, publication and quiesced drain mechanics.

use crate::{
    cookie::{COOKIE_PAGES, Cookie, SPT_ENTRIES},
    htt::umac_recovery::{Stage, StagePermit},
    platform_lifecycle::Quiesced,
    transport::BootIdentity,
};
use core::num::{NonZeroU16, NonZeroU64};
use core::{
    marker::PhantomData,
    mem::{ManuallyDrop, replace},
};

/// Descriptor pool validation, lifecycle or resource admission failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Storage extent or cookie pool geometry is invalid.
    InvalidGeometry,
    /// Storage contains a prepared or published descriptor owner.
    OccupiedStorage,
    /// All slots are currently reserved or published.
    Exhausted,
    /// Host-only allocation serial cannot advance without wrapping.
    SerialExhausted,
    /// Descriptor identity belongs to another device boot.
    WrongBoot,
    /// Cookie lies outside this pool's primary-table range.
    WrongPool,
    /// Reservation no longer names the outstanding allocation.
    StaleReservation,
    /// Descriptor ownership has not been published.
    NotPublished,
    /// The expected descriptor owner is absent.
    OwnerUnavailable,
    /// Caller output already contains an owner.
    OccupiedOutput,
    /// A terminal consumer returned its original owner without accepting it.
    RetirementRejected,
    /// Pool has been retired and cannot accept work.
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
    /// Empty caller-owned descriptor slot before free-list construction.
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
    /// Physical device boot that owns the descriptor.
    pub boot: BootIdentity,
    /// Packed hardware cookie selecting this slot.
    pub cookie: Cookie,
    /// Non-repeating host allocation serial within the pool epoch.
    pub serial: NonZeroU64,
}

/// Unique unpublished descriptor reservation.
#[derive(Debug)]
#[must_use = "publish or cancel the prepared descriptor owner"]
pub struct Reservation {
    identity: Identity,
}

impl Reservation {
    /// Exact boot, cookie and allocation serial associated with this reservation.
    #[must_use = "use the cookie in the ring descriptor"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }
}

/// Rejected reservation returning the original packet owner intact.
#[derive(Debug)]
pub struct ReserveError<T> {
    /// Reason slot reservation failed.
    pub reason: Error,
    /// Owner that never entered the pool.
    pub owner: T,
}

/// Rejected publication or cancellation returning the outstanding reservation.
#[derive(Debug)]
pub struct ReservationError {
    /// Reason the reservation transition was rejected.
    pub reason: Error,
    /// Unique unpublished reservation returned to the caller.
    pub reservation: Reservation,
}

/// Exclusive descriptor storage with a stable extent. It may be borrowed
/// in tests or owned by a movable runtime worker.
pub trait Storage<T>: AsRef<[Slot<T>]> + AsMut<[Slot<T>]> {}

impl<T, S: AsRef<[Slot<T>]> + AsMut<[Slot<T>]>> Storage<T> for S {}

#[derive(Clone, Copy, Debug)]
struct TxRecovery {
    serial: NonZeroU64,
    peer: BootIdentity,
    next: usize,
    faulted: bool,
}

/// One descriptor pool occupies consecutive full SPT pages.
///
/// Distinct pools
/// in an epoch must have disjoint cookie ranges; the device configures them
/// once, before publication. FIFO reuse matches the C driver's free lists.
#[derive(Debug)]
pub struct Pool<T, S> {
    boot: BootIdentity,
    first_page: u16,
    slots: S,
    owner: PhantomData<T>,
    head: Option<usize>,
    tail: Option<usize>,
    free: usize,
    last_serial: u64,
    retired: bool,
    recovery: Option<TxRecovery>,
}

impl<T, S: Storage<T>> Pool<T, S> {
    /// Initialize a fresh pool using vacant caller storage.
    ///
    /// # Errors
    /// Requires a positive integral number of SPT pages, fitting the wire
    /// page range, and no outstanding owners. A failed preflight leaves
    /// the original storage in the input slot.
    pub fn new(
        boot: BootIdentity,
        layout: Layout,
        pool: u16,
        storage: &mut Option<S>,
    ) -> Result<Self, Error> {
        let first_page = layout.first_page(pool)?;
        let slots = storage.as_ref().ok_or(Error::InvalidGeometry)?.as_ref();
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
        let mut slots = storage.take().ok_or(Error::InvalidGeometry)?;
        for (index, slot) in slots.as_mut().iter_mut().enumerate() {
            slot.state = State::Free {
                next: (index + 1 < count).then_some(index + 1),
            };
        }
        Ok(Self {
            boot,
            first_page,
            slots,
            owner: PhantomData,
            head: Some(0),
            tail: Some(count - 1),
            free: count,
            last_serial: 0,
            retired: false,
            recovery: None,
        })
    }

    /// Physical device boot owning this pool.
    #[must_use = "bind packet ownership to the device boot"]
    pub const fn boot_identity(&self) -> BootIdentity {
        self.boot
    }

    /// Number of currently free descriptor slots.
    #[must_use = "check available descriptor owners"]
    pub const fn free(&self) -> usize {
        self.free
    }

    fn inactive(&self) -> bool {
        self.retired
            || self
                .recovery
                .is_some_and(|cursor| cursor.faulted || cursor.next != self.slots.as_ref().len())
    }

    /// Scan the original cookie namespace during joined recovery. A
    /// prepared reservation indicates an incomplete producer join.
    pub(crate) fn recovery_slot(&self, index: usize) -> Result<Option<(Identity, &T)>, Error> {
        if self.inactive() {
            return Err(Error::Inactive);
        }
        let slot = self.slots.as_ref().get(index).ok_or(Error::WrongPool)?;
        match &slot.state {
            State::Free { .. } => Ok(None),
            State::Prepared { .. } => Err(Error::OccupiedStorage),
            State::Published { serial, owner } => Ok(Some((
                Identity {
                    boot: self.boot,
                    cookie: self.cookie(index)?,
                    serial: *serial,
                },
                owner,
            ))),
        }
    }

    pub(crate) fn slot_count(&self) -> usize {
        self.slots.as_ref().len()
    }

    fn index(&self, cookie: Cookie) -> Result<usize, Error> {
        let page = cookie
            .page()
            .checked_sub(self.first_page)
            .ok_or(Error::WrongPool)?;
        let index = usize::from(page) * usize::from(SPT_ENTRIES) + usize::from(cookie.entry());
        if index >= self.slots.as_ref().len() {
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
        if self.inactive() {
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
        let State::Free { next } = self.slots.as_ref()[index].state else {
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
        self.slots.as_mut()[index].state = State::Prepared { serial, owner };
        Ok(Reservation {
            identity: Identity {
                boot: self.boot,
                cookie,
                serial,
            },
        })
    }

    fn prepared_index(&self, reservation: &Reservation) -> Result<usize, Error> {
        if self.inactive() {
            return Err(Error::Inactive);
        }
        if reservation.identity.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let index = self.index(reservation.identity.cookie)?;
        if !matches!(self.slots.as_ref()[index].state, State::Prepared { serial, .. } if serial == reservation.identity.serial)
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
        let state = replace(
            &mut self.slots.as_mut()[index].state,
            State::Free { next: None },
        );
        if let State::Prepared { serial, owner } = state {
            self.slots.as_mut()[index].state = State::Published {
                serial,
                owner: ManuallyDrop::new(owner),
            };
            Ok(reservation.identity)
        } else {
            self.slots.as_mut()[index].state = state;
            Err(ReservationError {
                reason: Error::StaleReservation,
                reservation,
            })
        }
    }

    fn append_free(&mut self, index: usize) {
        self.slots.as_mut()[index].state = State::Free { next: None };
        if let Some(tail) = self.tail {
            self.slots.as_mut()[tail].state = State::Free { next: Some(index) };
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
        let state = replace(
            &mut self.slots.as_mut()[index].state,
            State::Free { next: None },
        );
        if let State::Prepared { owner, .. } = state {
            self.append_free(index);
            Ok(owner)
        } else {
            self.slots.as_mut()[index].state = state;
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
        if self.inactive() {
            return Err(Error::Inactive);
        }
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let index = self.index(cookie)?;
        let State::Published { owner, .. } = &self.slots.as_ref()[index].state else {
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
        let state = replace(
            &mut self.slots.as_mut()[index].state,
            State::Free { next: None },
        );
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
            self.slots.as_mut()[index].state = state;
            Err(Error::NotPublished)
        }
    }

    pub(crate) fn preflight(&self, count: u32) -> Result<(), Error> {
        if self.inactive() {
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
        if self.inactive() {
            return Err(Error::Inactive);
        }
        if identity.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let index = self.index(identity.cookie)?;
        let serial = match &self.slots.as_ref()[index].state {
            State::Prepared { serial, .. } | State::Published { serial, .. } => *serial,
            State::Free { .. } => return Err(Error::StaleReservation),
        };
        if serial != identity.serial {
            return Err(Error::StaleReservation);
        }
        let state = replace(
            &mut self.slots.as_mut()[index].state,
            State::Free { next: None },
        );
        let owner = match state {
            State::Prepared { owner, .. } => owner,
            State::Published { owner, .. } => ManuallyDrop::into_inner(owner),
            State::Free { .. } => {
                self.slots.as_mut()[index].state = state;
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
        Ok(self.take_slot(index))
    }

    fn take_slot(&mut self, index: usize) -> Option<T> {
        let state = replace(
            &mut self.slots.as_mut()[index].state,
            State::Free { next: None },
        );
        let owner = match state {
            State::Prepared { owner, .. } => owner,
            State::Published { owner, .. } => ManuallyDrop::into_inner(owner),
            State::Free { .. } => {
                self.slots.as_mut()[index].state = state;
                return None;
            }
        };
        self.append_free(index);
        Some(owner)
    }

    /// Drain the complete pool after the producer group has quiesced.
    /// No slot from this epoch may be reserved again.
    ///
    /// # Errors
    /// Rejects a fence from another boot without changing any owner.
    /// A rejected handoff restores the original slot, preserves the
    /// accepted prefix, and stops without reopening the retired pool.
    pub fn drain_all(
        &mut self,
        proof: &Quiesced,
        mut retire: impl FnMut(T) -> Result<(), T>,
    ) -> Result<(), Error> {
        if !proof.contains(self.boot) {
            return Err(Error::WrongBoot);
        }
        self.retired = true;
        self.drain_slots(&mut retire)
    }

    /// Drain an exclusive subengine's dedicated pool after its complete
    /// producer and completion fence, without retiring the surrounding
    /// WLAN boot. Only the original scoped engine owner may call this.
    /// No later wire completion from the old instance may be possible.
    pub(crate) fn drain_after_exclusive_fence(
        &mut self,
        mut retire: impl FnMut(T),
    ) -> Result<(), Error> {
        if self.inactive() {
            return Err(Error::Inactive);
        }
        self.drain_slots(&mut |owner| {
            retire(owner);
            Ok(())
        })
    }

    /// Reconcile still-published TX owners after a real paired UMAC
    /// producer exclusion. Keep this boot's cookie namespace, free-list
    /// and allocation serial. Each call visits at most the specified
    /// number of slots. A successful repeated serial is a no-op.
    ///
    /// Backend contract: both original producer domains and old
    /// completion sources are excluded, and all private reservations
    /// and detached terminal owners have joined. The stage permit only
    /// binds this operation to the recovery; it is not physical proof.
    ///
    /// # Errors
    /// Rejects a foreign/stale permit, an incomplete join, or an owner
    /// rejected by the upper consumer. A failed transfer retains the
    /// original slot and faults this recovery; only terminal drain may
    /// subsequently retire its remaining owners.
    pub fn reconcile_tx(
        &mut self,
        permit: &StagePermit,
        slots_per_pass: usize,
        mut retire: impl FnMut(T) -> Result<(), T>,
    ) -> Result<bool, Error> {
        if permit.setup().boot() != self.boot {
            return Err(Error::WrongBoot);
        }
        if permit.stage() != Stage::PostResetStart || slots_per_pass == 0 {
            return Err(Error::StaleReservation);
        }
        if self.retired {
            return Err(Error::Inactive);
        }
        let count = self.slots.as_ref().len();
        let serial = permit.serial();
        let peer = permit.peer().boot();
        let mut cursor = TxRecovery {
            serial,
            peer,
            next: 0,
            faulted: false,
        };
        if let Some(old) = self.recovery {
            if old.faulted {
                return Err(Error::Inactive);
            }
            if old.peer != peer || serial < old.serial {
                return Err(Error::StaleReservation);
            }
            if old.serial == serial {
                cursor = old;
            } else if old.next != count {
                return Err(Error::Inactive);
            }
        }
        self.recovery = Some(TxRecovery {
            faulted: true,
            ..cursor
        });
        let end = cursor.next.saturating_add(slots_per_pass).min(count);
        for index in cursor.next..end {
            if matches!(self.slots.as_ref()[index].state, State::Prepared { .. }) {
                return Err(Error::OccupiedStorage);
            }
            self.drain_slot(index, &mut retire)?;
        }
        cursor.next = end;
        self.recovery = Some(cursor);
        Ok(end == count)
    }

    fn drain_slots(&mut self, retire: &mut impl FnMut(T) -> Result<(), T>) -> Result<(), Error> {
        for index in 0..self.slots.as_ref().len() {
            self.drain_slot(index, retire)?;
        }
        Ok(())
    }

    fn drain_slot(
        &mut self,
        index: usize,
        retire: &mut impl FnMut(T) -> Result<(), T>,
    ) -> Result<(), Error> {
        let state = replace(
            &mut self.slots.as_mut()[index].state,
            State::Free { next: None },
        );
        let (serial, owner, published) = match state {
            State::Prepared { serial, owner } => (serial, owner, false),
            State::Published { serial, owner } => (serial, ManuallyDrop::into_inner(owner), true),
            State::Free { .. } => {
                self.slots.as_mut()[index].state = state;
                return Ok(());
            }
        };
        match retire(owner) {
            Ok(()) => self.append_free(index),
            Err(owner) => {
                self.slots.as_mut()[index].state = if published {
                    State::Published {
                        serial,
                        owner: ManuallyDrop::new(owner),
                    }
                } else {
                    State::Prepared { serial, owner }
                };
                return Err(Error::RetirementRejected);
            }
        }
        Ok(())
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

    /// Number of descriptor slots to allocate for each pool.
    #[must_use = "allocate the exact slot count per pool"]
    pub const fn slots_per_pool(self) -> usize {
        self.pages_per_pool.get() as usize * SPT_ENTRIES as usize
    }
}
