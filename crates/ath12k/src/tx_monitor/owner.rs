// SPDX-License-Identifier: GPL-2.0-only
//! Independent, original TX-monitor DMA owners.
//!
//! The full-width opaque cookie is carried by `MON_INGRESS_RING` and
//! returned by `MON_DESTINATION_RING` or `MON_BUFFER_ADDR`. Unlike ordinary
//! RX cookie conversion, no pointer or shortened cookie is resolved.
//! Source consumption only returns ring space; DMA ownership ends at a
//! matching terminal destination/packet reference or the physical fence.

use super::{Completion, Destination, EndReason, PacketReference};
use crate::{
    monitor::Buffer,
    platform_lifecycle::Quiesced,
    rx_wire::{RX_DMA_BYTES, Window},
    srng::{self, DestinationIo, Geometry, Slot as RingSlot, Source, SourceIo},
    transport::BootIdentity,
};
use core::{marker::PhantomData, mem::ManuallyDrop, num::NonZeroU64};

/// Stride of the original ingress and destination descriptors.
pub const ENTRY_BYTES: usize = 16;

/// Firmware-owned mapping geometry used by this monitor profile.
pub const BUFFER_BYTES: u16 = RX_DMA_BYTES;

/// Encode the exact source entry for a previously checked original mapping.
///
/// The unused WBM return-manager and short-cookie fields remain zero.
/// The complete opaque identity is stored separately at byte eight.
#[must_use = "publish the full original buffer cookie"]
pub fn source(window: Window, cookie: NonZeroU64) -> [u8; ENTRY_BYTES] {
    let mut bytes = [0; ENTRY_BYTES];
    bytes[..8].copy_from_slice(&window.address().to_le_bytes());
    bytes[8..].copy_from_slice(&cookie.get().to_le_bytes());
    bytes
}

/// TX-monitor owner failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid or occupied storage, or incompatible ring geometry.
    Geometry,
    /// Pool is poisoned or its supplied poll inventory is invalid.
    Inactive,
    /// Full-width allocation cookie cannot advance without wrapping.
    CookieExhausted,
    /// No slot for the next original owner.
    Exhausted,
    /// Returned cookie is not the exact live allocation identity.
    Cookie(u64),
    /// Malformed packet metadata cannot establish an ownership transfer.
    Packet(u64),
    /// Ring pointer validation failure.
    Ring(srng::Error),
    /// An embedded packet reference contradicted metadata-only capture.
    UnexpectedPacket,
    /// Fence belongs to a different physical boot.
    WrongBoot,
}

#[derive(Debug)]
struct Published<T> {
    cookie: NonZeroU64,
    buffer: ManuallyDrop<Buffer<T>>,
}

/// Caller-owned vacant or firmware-owned slot. Dropping the storage does
/// not release a mapping that may still be reachable by DMA.
#[derive(Debug)]
pub struct Slot<T> {
    state: SlotState<T>,
}

#[derive(Debug)]
enum SlotState<T> {
    Vacant { next: Option<usize> },
    Live(Published<T>),
}

impl<T> Slot<T> {
    /// Initialize backing storage before transferring it to the pool.
    #[must_use = "initialize an independent owner slot"]
    pub const fn vacant() -> Self {
        Self {
            state: SlotState::Vacant { next: None },
        }
    }
}

/// First failure during source refill; earlier successfully staged entries
/// have already been published.
#[derive(Debug, Eq, PartialEq)]
pub enum RefillStop<A, W> {
    /// Allocation did not yield an original mapping.
    Allocate(A),
    /// Ring descriptor write failed before publication.
    Write(W),
    /// Owner or ring failure.
    State(Error),
}

/// Actual publication progress.
#[derive(Debug, Eq, PartialEq)]
pub struct Refill<A, W> {
    /// Count of newly posted original buffer owners.
    pub posted: u32,
    /// First error, if any.
    pub stop: Option<RefillStop<A, W>>,
}

/// Original descriptor and any owner returned by it. A drop notification
/// carries no buffer and cannot retire one.
#[derive(Debug)]
pub enum Event<T> {
    /// Backpressure loss, with complete original descriptor.
    Drop(Destination),
    /// Original terminal buffer owner; the adapter synchronizes its DMA
    /// mapping before reading the raw bytes, even on flush/truncation.
    Buffer {
        /// Full original destination descriptor.
        descriptor: Destination,
        /// Original mapping and allocator owner.
        buffer: Buffer<T>,
    },
}

/// Destination batch failure.
#[derive(Debug, Eq, PartialEq)]
pub enum PollError<E> {
    /// Original owner or ring invariant violated.
    State(Error),
    /// Reading an original destination entry failed.
    Read(E),
    /// Adapter could not process a returned original buffer.
    Consume(E),
}

/// Finite acquired snapshot progress.
#[derive(Debug, Eq, PartialEq)]
pub struct Poll<E> {
    /// Count of consumed destination descriptors.
    pub descriptors: u32,
    /// Count of original terminal window descriptors (not loss estimates).
    pub windows: u32,
    /// More entries remain in the acquired snapshot or next refresh.
    pub more: bool,
    /// First failure; previously copied events were still delivered.
    pub fault: Option<PollError<E>>,
}

/// Exact independent buffer inventory.
///
/// The source ring is transferred into this owner, not supplied anew at each refill. One source may feed multiple
/// real destination rings on the same device, serialized by the adapter.
#[derive(Debug)]
pub struct Pool<T, S, B> {
    boot: BootIdentity,
    source: ManuallyDrop<Source<B>>,
    slots: S,
    head: Option<usize>,
    tail: Option<usize>,
    live: u32,
    last_serial: u64,
    // power-of-two addressable slot span; serial occupies remaining bits.
    span: u64,
    poisoned: bool,
    marker: PhantomData<T>,
}

/// Restricted access to outstanding owners while processing returned status bytes.
///
/// An embedded packet reference contradicts the metadata-only filter.
/// Stop all new publication, but account for the original mapping when valid.
#[derive(Debug)]
pub struct Claims<'a, T> {
    slots: &'a mut [Slot<T>],
    live: &'a mut u32,
    head: &'a mut Option<usize>,
    tail: &'a mut Option<usize>,
    span: u64,
    poisoned: &'a mut bool,
}

impl<T> Claims<'_, T> {
    fn take(&mut self, cookie: u64) -> Result<Buffer<T>, Error> {
        let slot_index =
            usize::try_from(cookie & (self.span - 1)).map_err(|_| Error::Cookie(cookie))?;
        let slot = self
            .slots
            .get_mut(slot_index)
            .ok_or(Error::Cookie(cookie))?;
        if !matches!(&slot.state, SlotState::Live(entry) if entry.cookie.get() == cookie) {
            return Err(Error::Cookie(cookie));
        }
        let SlotState::Live(entry) =
            core::mem::replace(&mut slot.state, SlotState::Vacant { next: None })
        else {
            return Err(Error::Cookie(cookie));
        };
        // FIFO free-list: retired slots can be reused without a scan and
        // their previous full cookie can never name the new allocation.
        if let Some(tail) = *self.tail {
            self.slots[tail].state = SlotState::Vacant {
                next: Some(slot_index),
            };
        } else {
            *self.head = Some(slot_index);
        }
        *self.tail = Some(slot_index);
        *self.live -= 1;
        Ok(ManuallyDrop::into_inner(entry.buffer))
    }

    /// Retire the exact owner named by an unexpected embedded packet
    /// reference. The caller must sync the returned original mapping and
    /// account for the packet separately; never expose it as power evidence.
    ///
    /// # Errors
    /// Malformed extent/reserved bits, absent, stale or duplicate cookie.
    /// On malformed metadata the original owner stays retained for the fence.
    pub fn packet(&mut self, reference: PacketReference<'_>) -> Result<Buffer<T>, Error> {
        *self.poisoned = true;
        let cookie = reference.cookie();
        if reference.has_reserved_bits() || reference.dma_bytes() > BUFFER_BYTES {
            return Err(Error::Packet(cookie));
        }
        self.take(cookie)
    }
}

/// Number of simultaneously posted owners; descriptor consumption alone
/// does not make a new owner slot available.
///
/// # Errors
/// Invalid original 16-byte source ring geometry.
pub fn slots(geometry: Geometry) -> Result<usize, Error> {
    if geometry.stride_words() != 4 {
        return Err(Error::Geometry);
    }
    usize::try_from(geometry.capacity()).map_err(|_| Error::Geometry)
}

impl<T, S: AsRef<[Slot<T>]> + AsMut<[Slot<T>]>, B: SourceIo> Pool<T, S, B> {
    /// Bind an original fresh source ring and vacant caller-owned storage.
    /// The kernel adapter must transfer these resources from its exclusive
    /// per-device initialized inventory, before HTT publication.
    ///
    /// # Errors
    /// Wrong geometry, nonempty storage, or already active ring.
    /// Failure leaves the storage and source in their input options.
    pub fn new(
        boot: BootIdentity,
        source: &mut Option<Source<B>>,
        storage: &mut Option<S>,
    ) -> Result<Self, Error> {
        let ring = source.as_ref().ok_or(Error::Geometry)?;
        let count = slots(ring.geometry())?;
        let backing = storage.as_ref().ok_or(Error::Geometry)?.as_ref();
        if backing.len() != count
            || backing
                .iter()
                .any(|slot| !matches!(slot.state, SlotState::Vacant { .. }))
            || ring.staged() != 0
            || ring.outstanding() != 0
            || ring.consumed() != 0
        {
            return Err(Error::Geometry);
        }
        // The source ring geometry requires at least two entries.
        let span = u64::from(ring.geometry().capacity()).next_power_of_two();
        let mut storage = storage.take().ok_or(Error::Geometry)?;
        for (index, slot) in storage.as_mut().iter_mut().enumerate() {
            slot.state = SlotState::Vacant {
                next: (index + 1 < count).then_some(index + 1),
            };
        }
        let source = source.take().ok_or(Error::Geometry)?;
        Ok(Self {
            boot,
            source: ManuallyDrop::new(source),
            slots: storage,
            head: Some(0),
            tail: Some(count - 1),
            live: 0,
            last_serial: 0,
            span,
            poisoned: false,
            marker: PhantomData,
        })
    }

    /// Exact boot whose physical fence is required to release live mappings.
    #[must_use = "bind all returned owners to the original device epoch"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Count of outstanding original DMA owners.
    #[must_use = "inspect actual retained mapping ownership"]
    pub const fn live(&self) -> u32 {
        self.live
    }

    /// Original source supply debt, not consumed descriptor count.
    #[must_use = "replenish only the actual owner deficit"]
    pub fn debt(&self) -> u32 {
        self.source.geometry().capacity() - self.live
    }

    /// Whether capture must stop and the original owner be recovered.
    #[must_use = "do not resume a poisoned or retired capture"]
    pub const fn inactive(&self) -> bool {
        self.poisoned
    }

    fn next_slot(&self) -> Result<(usize, Option<usize>), Error> {
        let index = self.head.ok_or(Error::Exhausted)?;
        match self.slots.as_ref().get(index).map(|slot| &slot.state) {
            Some(SlotState::Vacant { next }) => Ok((index, *next)),
            _ => Err(Error::Geometry),
        }
    }

    fn cookie(&self, index: usize) -> Result<(u64, NonZeroU64), Error> {
        let serial = self
            .last_serial
            .checked_add(1)
            .ok_or(Error::CookieExhausted)?;
        let value = serial
            .checked_mul(self.span)
            .and_then(|base| base.checked_add(index as u64))
            .and_then(NonZeroU64::new)
            .ok_or(Error::CookieExhausted)?;
        Ok((serial, value))
    }

    /// Replenish a bounded prefix using original mapped buffers.
    /// Owners enter the inventory before the ordered source publication.
    /// Source tail consumption only reclaims descriptor space.
    pub fn refill<A, W>(
        &mut self,
        limit: u32,
        mut allocate: impl FnMut() -> Result<Buffer<T>, A>,
        mut write: impl FnMut(&mut B, RingSlot, [u8; ENTRY_BYTES]) -> Result<(), W>,
    ) -> Refill<A, W> {
        let mut report = Refill {
            posted: 0,
            stop: None,
        };
        if self.inactive() {
            report.stop = Some(RefillStop::State(Error::Inactive));
            return report;
        }
        if let Err(error) = self.source.refresh() {
            self.poisoned = true;
            report.stop = Some(RefillStop::State(Error::Ring(error)));
            return report;
        }
        self.source.reclaim_consumed();
        let count = limit.min(self.debt()).min(self.source.free());
        for _ in 0..count {
            let allocation = self.next_slot().and_then(|(index, next)| {
                self.cookie(index)
                    .map(|(serial, cookie)| (index, next, serial, cookie))
            });
            let (index, next, serial, cookie) = match allocation {
                Ok(value) => value,
                Err(error) => {
                    self.poisoned = true;
                    report.stop = Some(RefillStop::State(error));
                    break;
                }
            };
            let buffer = match allocate() {
                Ok(buffer) => buffer,
                Err(error) => {
                    report.stop = Some(RefillStop::Allocate(error));
                    break;
                }
            };
            let bytes = source(buffer.window, cookie);
            match self.source.stage(|io, slot| write(io, slot, bytes)) {
                Ok(true) => {
                    self.slots.as_mut()[index].state = SlotState::Live(Published {
                        cookie,
                        buffer: ManuallyDrop::new(buffer),
                    });
                    self.live += 1;
                    self.last_serial = serial;
                    self.head = next;
                    if next.is_none() {
                        self.tail = None;
                    }
                }
                Ok(false) => break,
                Err(error) => {
                    report.stop = Some(RefillStop::Write(error));
                    break;
                }
            }
        }
        report.posted = self.source.publish();
        report
    }

    fn claims(&mut self) -> Claims<'_, T> {
        Claims {
            slots: self.slots.as_mut(),
            live: &mut self.live,
            head: &mut self.head,
            tail: &mut self.tail,
            span: self.span,
            poisoned: &mut self.poisoned,
        }
    }

    fn claim(&mut self, descriptor: Destination) -> Result<Event<T>, Error> {
        match descriptor.completion() {
            Completion::Drop { .. } => Ok(Event::Drop(descriptor)),
            Completion::Buffer { cookie, .. } => {
                let buffer = self.claims().take(cookie)?;
                Ok(Event::Buffer { descriptor, buffer })
            }
        }
    }

    /// Consume a finite acquired prefix of an original destination ring.
    /// Every returned descriptor is copied and its matching original owner
    /// claimed before releasing the slot. All copied events are delivered
    /// even if an earlier callback failed; no callback may publish or drain.
    /// A loss record never claims an owner. Invalid cookies and read faults
    /// leave the offending entry unconsumed and poison the pool.
    ///
    /// The adapter owns the exclusive destination ring binding and must
    /// synchronize each returned mapping before interpreting its data.
    pub fn poll<D: DestinationIo, E>(
        &mut self,
        ring: &mut srng::Destination<D>,
        descriptor_limit: u32,
        scratch: &mut [Option<Event<T>>],
        mut read: impl FnMut(&mut D, RingSlot) -> Result<[u8; ENTRY_BYTES], E>,
        mut consume: impl FnMut(&mut Claims<'_, T>, Event<T>) -> Result<(), E>,
    ) -> Poll<E> {
        let mut report = Poll {
            descriptors: 0,
            windows: 0,
            more: false,
            fault: None,
        };
        if self.inactive()
            || ring.geometry().stride_words() != 4
            || scratch.is_empty()
            || scratch.iter().any(Option::is_some)
        {
            report.fault = Some(PollError::State(Error::Inactive));
            return report;
        }
        if descriptor_limit == 0 {
            return report;
        }
        let mut snapshot = match ring.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.poisoned = true;
                report.fault = Some(PollError::State(Error::Ring(error)));
                return report;
            }
        };
        while report.descriptors < descriptor_limit && snapshot.remaining() != 0 {
            let count = ((descriptor_limit - report.descriptors) as usize).min(scratch.len());
            let batch = snapshot.batch(&mut scratch[..count], |io, slot| {
                let descriptor = Destination::new(read(io, slot).map_err(PollError::Read)?);
                let event = self.claim(descriptor).map_err(PollError::State)?;
                if matches!(
                    descriptor.completion(),
                    Completion::Buffer {
                        reason: EndReason::Terminal,
                        ..
                    }
                ) {
                    report.windows += 1;
                }
                Ok((event, false))
            });
            let Ok(batch) = batch else {
                self.poisoned = true;
                report.fault = Some(PollError::State(Error::Inactive));
                break;
            };
            report.descriptors += batch.copied;
            // A read/claim fault occurred before the callbacks.
            if let Some(error) = batch.fault {
                self.poisoned = true;
                report.fault = Some(error);
            }
            // Do not skip later copied events. Their owners have already
            // crossed the ring release boundary and may include references.
            for event in scratch[..count].iter_mut().filter_map(Option::take) {
                if let Err(error) = consume(&mut self.claims(), event) {
                    self.poisoned = true;
                    if report.fault.is_none() {
                        report.fault = Some(PollError::Consume(error));
                    }
                }
            }
            if self.poisoned && report.fault.is_none() {
                report.fault = Some(PollError::State(Error::UnexpectedPacket));
            }
            if self.poisoned || batch.copied == 0 {
                break;
            }
        }
        report.more = snapshot.remaining() != 0;
        if !report.more && !self.poisoned {
            match ring.refresh() {
                Ok(_) => report.more = ring.available() != 0,
                Err(error) => {
                    self.poisoned = true;
                    report.fault = Some(PollError::State(Error::Ring(error)));
                }
            }
        }
        report
    }

    /// Release all remaining original mappings and recover the original
    /// source ring only after the actual physical group has been fenced.
    /// The returned ring is retired; it cannot represent a new boot.
    ///
    /// # Errors
    /// A foreign fence returns the original pool intact.
    pub fn drain(
        mut self,
        proof: &Quiesced,
        mut retire: impl FnMut(Buffer<T>),
    ) -> Result<Source<B>, DrainError<Self>> {
        if !proof.contains(self.boot) {
            return Err(DrainError {
                reason: Error::WrongBoot,
                pool: self,
            });
        }
        for slot in self.slots.as_mut() {
            if let SlotState::Live(entry) =
                core::mem::replace(&mut slot.state, SlotState::Vacant { next: None })
            {
                retire(ManuallyDrop::into_inner(entry.buffer));
            }
        }
        Ok(ManuallyDrop::into_inner(self.source))
    }
}

/// A rejected fence returns the original source and all outstanding owners.
#[derive(Debug)]
pub struct DrainError<P> {
    /// Reason the fence was rejected.
    pub reason: Error,
    /// Original pool, still responsible for its DMA resources.
    pub pool: P,
}
