// SPDX-License-Identifier: GPL-2.0-only
//! Per-pool TX allocation and terminal ownership transfer.
//!
//! The pool lock serializes free-list and slot state. The caller maps DMA,
//! keeps the original accounting/pdev owner with the packet, stages the TCL
//! descriptor, marks the reservation published, and only then rings the
//! doorbell. The returned retirement is handled outside the pool lock.
//! Neither TCL descriptor consumption nor a WBM notification frees the owner.

use core::mem::{ManuallyDrop, replace};
use core::num::{NonZeroU16, NonZeroU64};
use core::ops::Range;

use crate::wbm::{COOKIE_PAGES, Cookie, SPT_ENTRIES, Terminal};
use crate::{srng, tcl, transport::BootIdentity};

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
#[must_use = "publish or cancel the prepared TX owner"]
pub struct Reservation {
    identity: Identity,
}

impl Reservation {
    #[must_use = "use the cookie in the TX descriptor"]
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

#[derive(Debug)]
pub struct Retirement<T> {
    pub identity: Identity,
    pub terminal: Terminal,
    pub owner: T,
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

    /// Reserve an owner before TCL publication. Failure returns the owner.
    ///
    /// # Errors
    /// Rejects exhausted slots or exhausted host allocation serials.
    pub fn reserve(&mut self, owner: T) -> Result<Reservation, ReserveError<T>> {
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

    /// Transfer a terminal owner exactly once, with its original pdev,
    /// packet, DMA and accounting metadata intact. Eligibility is checked
    /// while serialized with teardown; a disappearing pdev leaves its
    /// descriptor owned by teardown. The callback must not reenter the pool.
    ///
    /// The terminal identity includes the completion ring's device context.
    /// The wire cookie lacks a serial: the hardware must not deliver a
    /// duplicate terminal completion after that physical slot is reused.
    ///
    /// # Errors
    /// Wrong epoch/pool, unpublished slot or unavailable owner leave state
    /// unchanged. Nonterminal notifications cannot construct a Terminal.
    pub fn claim(
        &mut self,
        terminal: Terminal,
        eligible: impl FnOnce(&T) -> bool,
    ) -> Result<Retirement<T>, Error> {
        let boot = terminal.boot();
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let cookie = terminal.cookie();
        let index = self.index(cookie)?;
        let State::Published { owner, .. } = &self.slots[index].state else {
            return Err(Error::NotPublished);
        };
        if !eligible(owner) {
            return Err(Error::OwnerUnavailable);
        }
        let state = replace(&mut self.slots[index].state, State::Free { next: None });
        if let State::Published { serial, owner } = state {
            self.append_free(index);
            Ok(Retirement {
                identity: Identity {
                    boot,
                    cookie,
                    serial,
                },
                terminal,
                owner: ManuallyDrop::into_inner(owner),
            })
        } else {
            self.slots[index].state = state;
            Err(Error::NotPublished)
        }
    }

    /// Drain one owner only after the external device lifecycle has actually
    /// quiesced DMA, command rings and all completion producers. A matching
    /// boot value alone is not proof of quiescence. Discard old reservations
    /// and do not recreate a pool in that epoch.
    ///
    /// # Errors
    /// Rejects a wrong epoch or cookie outside this pool.
    pub fn drain_quiesced(
        &mut self,
        boot: BootIdentity,
        cookie: Cookie,
    ) -> Result<Option<T>, Error> {
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let index = self.index(cookie)?;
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
    /// Rejects a cookie outside the TX pool range.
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

    /// Find the next consecutive run. Holes, including rejected descriptors,
    /// do not split acquisitions of the same pool. The caller takes one
    /// lock per run and releases it before the next run. Advance a cursor
    /// instead of borrowing the whole batch through an iterator, so the
    /// caller can consume each run in place without allocating.
    #[must_use = "process consecutive runs without nested pool locks"]
    pub fn next_run(self, releases: &[Option<Terminal>], cursor: &mut usize) -> Option<Run> {
        let mut current = None;
        while let Some(record) = releases.get(*cursor) {
            if let Some(pool) = record
                .as_ref()
                .and_then(|release| self.pool(release.cookie()).ok())
            {
                match current {
                    Some((previous, _)) if pool != previous => break,
                    None => current = Some((pool, *cursor)),
                    _ => {}
                }
            }
            *cursor += 1;
        }
        current.map(|(pool, start)| Run {
            pool,
            records: start..*cursor,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Run {
    pub pool: u16,
    pub records: Range<usize>,
}

impl<T> Pool<'_, T> {
    /// Claim one run while the caller holds this pool's lock. The
    /// output is preallocated; retire DMA and call TX status callbacks
    /// only after releasing the pool lock.
    ///
    /// # Errors
    /// Rejects mismatched or already occupied output storage before
    /// transferring any owner. Individual failures remain in the output.
    pub fn claim_batch(
        &mut self,
        releases: &mut [Option<Terminal>],
        output: &mut [Option<Result<Retirement<T>, Error>>],
        mut eligible: impl FnMut(&T) -> bool,
    ) -> Result<usize, Error> {
        if releases.len() != output.len() {
            return Err(Error::InvalidGeometry);
        }
        if output.iter().any(Option::is_some) {
            return Err(Error::OccupiedOutput);
        }
        let mut retired = 0;
        for (release, result) in releases.iter_mut().zip(output) {
            if let Some(terminal) = release.take() {
                let claim = self.claim(terminal, &mut eligible);
                retired += usize::from(claim.is_ok());
                *result = Some(claim);
            }
        }
        Ok(retired)
    }
}

/// Caller-owned scratch for one transmission.
///
/// The owner includes the packet, mapped buffers and original accounting
/// metadata. Failed batch submission returns it intact, allowing a retry
/// on another ring without remapping. Success leaves only its identity.
#[derive(Debug)]
pub struct Submission<T> {
    command: tcl::Command,
    owner: Option<T>,
    identity: Option<Identity>,
}

impl<T> Submission<T> {
    pub const fn new(owner: T, command: tcl::Command) -> Self {
        Self {
            command,
            owner: Some(owner),
            identity: None,
        }
    }

    #[must_use = "inspect the owner when submission has not succeeded"]
    pub const fn owner(&self) -> Option<&T> {
        self.owner.as_ref()
    }

    #[must_use = "identify the published descriptor after successful submission"]
    pub const fn identity(&self) -> Option<Identity> {
        self.identity
    }

    #[must_use = "recover the original unpublished owner"]
    pub fn into_owner(self) -> Option<T> {
        self.owner
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum SubmitError<E> {
    Pool(Error),
    RingFull,
    RingBusy,
    InvalidRing,
    InvalidSubmission,
    Descriptor(tcl::Error),
    Write(E),
}

impl<T> Pool<'_, T> {
    /// Undo a reservation armed inside a transaction whose head was never
    /// published. This is private: a hardware-visible owner is never
    /// cancellable by the submission path.
    fn retract(&mut self, identity: Identity) -> Result<T, Error> {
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

    fn arm<E>(
        &mut self,
        entry: &mut Submission<T>,
        write: impl FnOnce(&[u8; tcl::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<(), SubmitError<E>> {
        let owner = entry.owner.take().ok_or(SubmitError::InvalidSubmission)?;
        let reservation = match self.reserve(owner) {
            Ok(reservation) => reservation,
            Err(error) => {
                entry.owner = Some(error.owner);
                return Err(SubmitError::Pool(error.reason));
            }
        };
        let identity = reservation.identity();
        // Record even the current reservation so the rollback also covers
        // a writer which fails after touching its private DMA descriptor.
        entry.identity = Some(identity);
        let descriptor = entry
            .command
            .encode(identity.cookie)
            .map_err(SubmitError::Descriptor)?;
        write(&descriptor).map_err(SubmitError::Write)?;
        self.publish(reservation)
            .map_err(|error| SubmitError::Pool(error.reason))?;
        Ok(())
    }

    fn rollback<E>(&mut self, entries: &mut [Submission<T>]) -> Result<(), SubmitError<E>> {
        // Only this transaction could have armed these identities. The
        // source ring still has its original private and published heads.
        for entry in entries {
            if let Some(identity) = entry.identity {
                entry.owner = Some(self.retract(identity).map_err(SubmitError::Pool)?);
                entry.identity = None;
            }
        }
        Ok(())
    }

    /// Submit an entire packet or TSO aggregate in one ordered doorbell.
    ///
    /// Hold the source ring and this pool exclusively until return. The
    /// writer receives the descriptor encoded with the reserved cookie
    /// and writes only the private descriptor. It must not publish the ring or consume the
    /// owner. The nonfallible accounting callback runs once after every
    /// owner is installed and before the head becomes hardware-visible.
    /// Pre-reserve any fallible accounting resources before calling this.
    /// No allocations, packet copies or nested pool locks are required.
    ///
    /// # Errors
    /// Capacity and input errors do not modify any state. A descriptor
    /// write failure rolls back every owner, leaves the private head
    /// unchanged and does not invoke accounting. Only unreachable
    /// descriptor bytes and free-list order may differ after rollback.
    /// An empty batch performs no accounting or publication.
    pub fn submit_batch<B: srng::SourceIo, E>(
        &mut self,
        ring: &mut srng::Source<B>,
        entries: &mut [Submission<T>],
        mut write: impl FnMut(&mut B, srng::Slot, &[u8; tcl::COMMAND_BYTES]) -> Result<(), E>,
        account: impl FnOnce(&[Submission<T>]),
    ) -> Result<u32, SubmitError<E>> {
        let count = u32::try_from(entries.len()).map_err(|_| SubmitError::RingFull)?;
        if count == 0 {
            return Ok(0);
        }
        if ring.geometry().stride_words() != tcl::COMMAND_WORDS {
            return Err(SubmitError::InvalidRing);
        }
        if ring.staged() != 0 {
            return Err(SubmitError::RingBusy);
        }
        if count > ring.free() {
            return Err(SubmitError::RingFull);
        }
        if entries.len() > self.free {
            return Err(SubmitError::Pool(Error::Exhausted));
        }
        if self.last_serial.checked_add(u64::from(count)).is_none() {
            return Err(SubmitError::Pool(Error::SerialExhausted));
        }
        if entries
            .iter()
            .any(|entry| entry.owner.is_none() || entry.identity.is_some())
        {
            return Err(SubmitError::InvalidSubmission);
        }
        let mut pending = entries.iter_mut();
        let staged = ring.stage_batch(count, |io, slot, _| {
            let entry = pending.next().ok_or(SubmitError::InvalidSubmission)?;
            self.arm(entry, |descriptor| write(io, slot, descriptor))
        });
        match staged {
            Ok(true) => {
                account(entries);
                Ok(ring.publish())
            }
            Ok(false) => Err(SubmitError::RingFull),
            Err(error) => {
                self.rollback(entries)?;
                Err(error)
            }
        }
    }
}
