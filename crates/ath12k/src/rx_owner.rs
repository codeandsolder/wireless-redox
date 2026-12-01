// SPDX-License-Identifier: GPL-2.0-only
//! RX refill descriptor slots and page-buffer ownership.
//!
//! A posted buffer is device-owned until a checked REO/WBM completion
//! transfers it. Reclaiming a consumed refill descriptor does not
//! release the page. A CPU synchronization step precedes any payload
//! access. The adapter retains the underlying page pool through recycle
//! and explicitly quiesces all DMA producers before draining.

use core::num::NonZeroU16;

use crate::{
    cookie::Cookie,
    cookie_pool::{self, Identity, Layout, Pool as CookiePool},
    release_layout::RxManagers,
    rx_route::{Event, Origin, Resolved},
    rx_wire::{self, REFILL_BYTES, Window},
    srng::{self, Slot, Source, SourceIo},
    transport::BootIdentity,
};

/// An unpublished page-backed owner prepared for the RXDMA data window.
/// Kernel-side preparation includes the appropriate DMA sync for device.
#[derive(Debug)]
pub struct Buffer<T> {
    window: Window,
    owner: T,
}

impl<T> Buffer<T> {
    pub const fn new(window: Window, owner: T) -> Self {
        Self { window, owner }
    }

    #[must_use = "use the checked DMA window for posting"]
    pub const fn window(&self) -> Window {
        self.window
    }

    #[must_use = "recover a never-published or quiesced page owner"]
    pub fn into_owner(self) -> T {
        self.owner
    }
}

pub type OwnerSlot<T> = cookie_pool::Slot<Buffer<T>>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Pool(cookie_pool::Error),
    Ring(srng::Error),
    Wire(rx_wire::Error),
    InvalidRing,
    RingBusy,
    MissingBuffer,
    WrongManager,
}

impl From<cookie_pool::Error> for Error {
    fn from(error: cookie_pool::Error) -> Self {
        Self::Pool(error)
    }
}
impl From<srng::Error> for Error {
    fn from(error: srng::Error) -> Self {
        Self::Ring(error)
    }
}
impl From<rx_wire::Error> for Error {
    fn from(error: rx_wire::Error) -> Self {
        Self::Wire(error)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum Stop<E> {
    Exhausted,
    RingFull,
    Failure(Error),
    Write(E),
}

#[derive(Debug, Eq, PartialEq)]
pub struct RefillReport<E> {
    pub posted: u32,
    pub stop: Option<Stop<E>>,
}

#[derive(Debug)]
pub struct ClaimError {
    pub reason: Error,
    pub completion: Resolved,
}

/// An RX slot is free after its terminal completion, but its buffer
/// is not returned to the adapter's CPU-data path until DMA sync.
#[derive(Debug)]
#[must_use = "sync for CPU or recycle the completed page without reading its contents"]
pub struct Reaped<T> {
    identity: Identity,
    origin: Origin,
    event: Event,
    buffer: Buffer<T>,
}

impl<T> Reaped<T> {
    #[must_use = "replenish the original device's refill ring"]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    #[must_use = "retain terminal RX descriptor metadata"]
    pub const fn event(&self) -> Event {
        self.event
    }

    /// Sync the full mapped data window, never skb metadata, before handing
    /// ownership to the CPU packet path. The adapter implements the correct
    /// page-pool or streaming DMA synchronization.
    ///
    /// # Errors
    /// If synchronization fails, the original completed owner is returned
    /// without exposing it through the CPU access type.
    pub fn sync<E>(
        mut self,
        synchronize: impl FnOnce(&mut T, Window) -> Result<(), E>,
    ) -> Result<CpuBuffer<T>, SyncError<T, E>> {
        if let Err(reason) = synchronize(&mut self.buffer.owner, self.buffer.window) {
            return Err(SyncError {
                reason,
                reaped: self,
            });
        }
        Ok(CpuBuffer {
            identity: self.identity,
            origin: self.origin,
            event: self.event,
            buffer: self.buffer,
        })
    }
}

#[derive(Debug)]
pub struct SyncError<T, E> {
    pub reason: E,
    pub reaped: Reaped<T>,
}

/// CPU-owned received buffer. The original page-pool handle remains
/// attached to the owner even after the cookie slot has been reused.
#[derive(Debug)]
pub struct CpuBuffer<T> {
    identity: Identity,
    origin: Origin,
    event: Event,
    buffer: Buffer<T>,
}

impl<T> CpuBuffer<T> {
    #[must_use = "retain the original boot and descriptor allocation identity"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    #[must_use = "retain the original RX device and link"]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    #[must_use = "retain the ring metadata for assembly"]
    pub const fn event(&self) -> Event {
        self.event
    }

    #[must_use = "bound payload reads to the synchronized window"]
    pub const fn window(&self) -> Window {
        self.buffer.window
    }

    #[must_use = "access the synchronized buffer"]
    pub const fn owner(&self) -> &T {
        &self.buffer.owner
    }

    #[must_use = "access the synchronized buffer"]
    pub const fn owner_mut(&mut self) -> &mut T {
        &mut self.buffer.owner
    }

    #[must_use = "transfer the synchronized packet/page owner"]
    pub fn into_owner(self) -> T {
        self.buffer.owner
    }
}

#[derive(Debug)]
pub struct Pool<'a, T> {
    slots: CookiePool<'a, Buffer<T>>,
    managers: RxManagers,
}

impl<'a, T> Pool<'a, T> {
    /// # Errors
    /// Rejects invalid page geometry, occupied storage.
    pub fn new(
        boot: BootIdentity,
        first_page: u16,
        pages: NonZeroU16,
        managers: RxManagers,
        slots: &'a mut [OwnerSlot<T>],
    ) -> Result<Self, Error> {
        let layout = Layout::new(first_page, pages, NonZeroU16::MIN)?;
        Ok(Self {
            slots: CookiePool::new(boot, layout, 0, slots)?,
            managers,
        })
    }

    #[must_use = "bound replenishment by free RX descriptor ownership"]
    pub const fn free(&self) -> usize {
        self.slots.free()
    }

    fn post_one<E>(
        &mut self,
        entry: &mut Option<Buffer<T>>,
        write: impl FnOnce(&[u8; REFILL_BYTES]) -> Result<(), E>,
    ) -> Result<(), Stop<E>> {
        let buffer = entry.take().ok_or(Stop::Failure(Error::MissingBuffer))?;
        let window = buffer.window;
        let reservation = match self.slots.reserve(buffer) {
            Ok(reservation) => reservation,
            Err(error) => {
                *entry = Some(error.owner);
                return Err(Stop::Failure(error.reason.into()));
            }
        };
        let identity = reservation.identity();
        let result = window
            .refill(identity.cookie, self.managers.refill())
            .map_err(|error| Stop::Failure(error.into()))
            .and_then(|bytes| write(&bytes).map_err(Stop::Write));
        if let Err(error) = result {
            *entry = Some(
                self.slots
                    .retract(identity)
                    .map_err(|reason| Stop::Failure(reason.into()))?,
            );
            return Err(error);
        }
        if let Err(error) = self.slots.publish(reservation) {
            *entry = Some(
                self.slots
                    .retract(identity)
                    .map_err(|reason| Stop::Failure(reason.into()))?,
            );
            return Err(Stop::Failure(error.reason.into()));
        }
        Ok(())
    }

    /// Publish the available prefix of prepared RX buffers, even if a
    /// later descriptor write fails. Independent refill buffers do not
    /// require the all-or-nothing TX aggregate transaction.
    ///
    /// The caller holds this pool and the refill ring exclusively. A
    /// single ordered doorbell exposes all successful entries. Unposted
    /// owners remain in caller storage. Refresh/reclaim refill ring slots
    /// without claiming the device-owned pages.
    ///
    /// # Errors
    /// Rejects a wrong ring geometry, busy private head, invalid remote
    /// pointer, exhausted serials, or a hole in the attempted prefix.
    pub fn refill<B: SourceIo, E>(
        &mut self,
        ring: &mut Source<B>,
        entries: &mut [Option<Buffer<T>>],
        mut write: impl FnMut(&mut B, Slot, &[u8; REFILL_BYTES]) -> Result<(), E>,
    ) -> Result<RefillReport<E>, Error> {
        if ring.geometry().stride_words() != 2 {
            return Err(Error::InvalidRing);
        }
        if ring.staged() != 0 {
            return Err(Error::RingBusy);
        }
        if entries.is_empty() {
            return Ok(RefillReport {
                posted: 0,
                stop: None,
            });
        }
        ring.refresh()?;
        ring.reclaim_consumed();
        let requested = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        let free =
            u32::try_from(self.slots.free()).map_err(|_| cookie_pool::Error::InvalidGeometry)?;
        let count = requested.min(ring.free()).min(free);
        self.slots.preflight(count)?;
        let count_usize =
            usize::try_from(count).map_err(|_| cookie_pool::Error::InvalidGeometry)?;
        let prefix = entries.get_mut(..count_usize).ok_or(Error::MissingBuffer)?;
        if prefix.iter().any(Option::is_none) {
            return Err(Error::MissingBuffer);
        }
        let mut stop = if count < requested {
            Some(if free < ring.free() {
                Stop::Exhausted
            } else {
                Stop::RingFull
            })
        } else {
            None
        };
        for entry in prefix {
            match ring.stage(|io, slot| self.post_one(entry, |bytes| write(io, slot, bytes))) {
                Ok(true) => {}
                Ok(false) => {
                    stop = Some(Stop::RingFull);
                    break;
                }
                Err(error) => {
                    stop = Some(error);
                    break;
                }
            }
        }
        Ok(RefillReport {
            posted: ring.publish(),
            stop,
        })
    }

    fn check_manager(&self, completion: &Resolved) -> Result<(), Error> {
        let valid = match completion.event() {
            Event::Wbm(entry) => entry.manager() == self.managers.release(),
            Event::Link { packet, .. } => {
                let manager = packet.buffer.manager;
                manager == self.managers.refill()
                    || manager == self.managers.release()
                    || completion.origin().device.checked_add(1) == Some(manager) && manager <= 3
            }
            Event::Reo(_) => true,
        };
        if valid {
            Ok(())
        } else {
            Err(Error::WrongManager)
        }
    }

    pub(crate) fn check_claim(&self, completion: &Resolved) -> Result<(), Error> {
        self.check_manager(completion)?;
        self.slots
            .check_published(completion.origin().boot, completion.cookie(), |buffer| {
                completion.event().physical().matches(buffer.window)
            })?;
        Ok(())
    }

    /// Transfer the posted page only after its originating directory and
    /// physical address agree with the live descriptor owner.
    ///
    /// # Errors
    /// Rejects wrong boot, absent owner, wrong WBM manager or mismatch
    /// between the published and returned physical address. The completion
    /// is returned intact; no owner is freed on error.
    pub fn claim(&mut self, completion: Resolved) -> Result<Reaped<T>, ClaimError> {
        let origin = completion.origin();
        let event = completion.event();
        if let Err(reason) = self.check_manager(&completion) {
            return Err(ClaimError { reason, completion });
        }
        let (identity, buffer) = self
            .slots
            .claim_published(origin.boot, completion.cookie(), |buffer| {
                event.physical().matches(buffer.window)
            })
            .map_err(|reason| ClaimError {
                reason: reason.into(),
                completion,
            })?;
        Ok(Reaped {
            identity,
            origin,
            event,
            buffer,
        })
    }

    /// Drain after the lifecycle has actually stopped all DMA producers,
    /// including partner radios and their WBM/REO rings. Never infer
    /// quiescence from a matching epoch alone.
    ///
    /// # Errors
    /// Rejects wrong boot or cookie outside this pool.
    pub fn drain_quiesced(
        &mut self,
        boot: BootIdentity,
        cookie: Cookie,
    ) -> Result<Option<Buffer<T>>, Error> {
        Ok(self.slots.drain_quiesced(boot, cookie)?)
    }
}
