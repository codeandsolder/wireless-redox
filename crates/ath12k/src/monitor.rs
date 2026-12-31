// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 RX monitor descriptors and independent DMA buffer identities.
//!
//! The monitor uses an 18-bit buffer ID, not an SPT conversion cookie.
//! Consuming a source descriptor never releases its buffer. Only a
//! terminal destination record, an embedded capture reference, or a complete
//! physical DMA fence can do so.

use core::mem::ManuallyDrop;

use crate::{
    monitor_status::PacketAddress,
    platform_lifecycle::Quiesced,
    rx_wire::{RX_DMA_BYTES, Window},
    srng::{self, Destination, DestinationIo, Geometry, Slot as RingSlot, Source, SourceIo},
    transport::BootIdentity,
};

/// Byte stride of both monitor ring entries.
pub const BYTES: usize = 16;
/// Independent firmware buffer ID namespace.
pub const ID_COUNT: u32 = 1 << 18;

/// End reason from the original monitor destination descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum End {
    /// This status buffer filled before the PPDU finished.
    Full,
    /// Firmware flushed the PPDU.
    Flush,
    /// Final status buffer for the PPDU.
    Ppdu,
    /// Hardware truncated the PPDU.
    Truncated,
}

impl End {
    /// Whether the original reference counts this record against PPDU budget.
    #[must_use = "account completed PPDUs against the poll budget"]
    pub const fn completes_ppdu(self) -> bool {
        matches!(self, Self::Ppdu)
    }

    /// Whether status data should be passed to the monitor consumer.
    #[must_use = "only deliver valid monitor payloads"]
    pub const fn has_data(self) -> bool {
        matches!(self, Self::Full | Self::Ppdu)
    }
}

/// A real terminal buffer completion, decoded without trusting the cookie.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Record {
    /// Independent buffer ID, not a converted packet address.
    pub id: u32,
    /// Hardware PPDU identifier.
    pub ppdu: u32,
    /// Byte offset of the end of status data.
    pub bytes: u16,
    /// Buffer termination reason.
    pub end: End,
    /// Monitor descriptor initiator bit.
    pub initiator: bool,
    /// Ring ID recorded by hardware.
    pub ring: u8,
    /// Four-bit hardware loop count.
    pub loops: u8,
}

impl Record {
    /// Interpret the RX destination `END_OFFSET` as the last written byte.
    /// Use only for the Wave7 live qualification. Never extend a flush,
    /// truncated record or a data window beyond its actual allocation.
    /// # Errors
    /// The inclusive end must fall inside the original DMA window.
    pub const fn with_inclusive_rx_end(mut self) -> Result<Self, Error> {
        if self.end.has_data() {
            if self.bytes >= RX_DMA_BYTES {
                return Err(Error::Extent(self.bytes));
            }
            self.bytes += 1;
        }
        Ok(self)
    }
}

/// Empty descriptors carry no usable ownership cookie.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    /// A descriptor without a buffer.
    Empty,
    /// A real terminal buffer record.
    Buffer(Record),
}

/// Validation or ownership failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid ring stride, count or backing inventory.
    Geometry,
    /// Buffer ID does not refer to an outstanding original owner.
    UnknownId(u32),
    /// Malformed terminal status extent.
    Extent(u16),
    /// No free independent buffer ID.
    Exhausted,
    /// Ring pointer validation failure.
    Ring(srng::Error),
    /// The owner has been retired or the proof covers another boot.
    Inactive,
}

/// Encode a source entry using a checked RX DMA data window.
/// # Errors
/// The independent buffer ID must fit its hardware field.
pub fn source(window: Window, id: u32) -> Result<[u8; BYTES], Error> {
    if id >= ID_COUNT {
        return Err(Error::UnknownId(id));
    }
    let mut bytes = [0; BYTES];
    bytes[..8].copy_from_slice(&window.address().to_le_bytes());
    bytes[8..12].copy_from_slice(&id.to_le_bytes());
    Ok(bytes)
}

/// Decode the original little-endian monitor destination entry.
/// # Errors
/// A real data record cannot extend beyond the original 2048-byte window.
pub const fn destination(bytes: [u8; BYTES]) -> Result<Completion, Error> {
    let [cookie, _, ppdu, flags] = bytes.as_chunks::<4>().0 else {
        return Err(Error::Geometry);
    };
    let info = u32::from_le_bytes(*flags);
    if info & (1 << 19) != 0 {
        return Ok(Completion::Empty);
    }
    let [lo, hi, middle, high] = *flags;
    let length = u16::from_le_bytes([lo, hi & 0x0f]);
    let end = match (info >> 16) & 3 {
        0 => End::Full,
        1 => End::Flush,
        2 => End::Ppdu,
        _ => End::Truncated,
    };
    if end.has_data() && length > RX_DMA_BYTES {
        return Err(Error::Extent(length));
    }
    Ok(Completion::Buffer(Record {
        id: u32::from_le_bytes(*cookie) & (ID_COUNT - 1),
        ppdu: u32::from_le_bytes(*ppdu),
        bytes: length,
        end,
        initiator: info & (1 << 18) != 0,
        ring: (middle >> 4) | (high << 4),
        loops: high >> 4,
    }))
}

/// An unpublished buffer with the exact original DMA window.
#[derive(Debug)]
pub struct Buffer<T> {
    /// DMA window associated with the owner.
    pub window: Window,
    /// Original allocator-specific buffer owner.
    pub owner: T,
}

/// One buffer slot. Dropping a published slot without a fence deliberately
/// retains its owner; descriptor consumption is not DMA completion.
#[derive(Debug)]
pub struct Slot<T>(Option<ManuallyDrop<Buffer<T>>>);

impl<T> Slot<T> {
    /// Empty backing storage.
    #[must_use = "initialize the independent buffer owner slot"]
    pub const fn vacant() -> Self {
        Self(None)
    }
}

/// Failure stopping a refill, with the successful prefix already published.
#[derive(Debug, Eq, PartialEq)]
pub enum RefillStop<A, W> {
    /// Allocation failed before staging the next entry.
    Allocate(A),
    /// Descriptor write failed before staging the next entry.
    Write(W),
    /// Native ring or ID inventory failure.
    State(Error),
}

/// Actual publication progress.
#[derive(Debug, Eq, PartialEq)]
pub struct Refill<A, W> {
    /// Successfully posted buffer owners.
    pub posted: u32,
    /// First error, if any.
    pub stop: Option<RefillStop<A, W>>,
}

/// Completed monitor record and its original buffer. The adapter must
/// synchronize this buffer for CPU before exposing any payload bytes.
#[derive(Debug)]
pub enum Event<T> {
    /// Empty descriptor, no buffer was transferred.
    Empty,
    /// Actual terminal completion and exactly one buffer owner.
    Buffer {
        /// Hardware completion metadata.
        record: Record,
        /// Original DMA buffer.
        buffer: Buffer<T>,
    },
}

/// Destination batch failure.
#[derive(Debug, Eq, PartialEq)]
pub enum PollError<E> {
    /// Invalid pointer, descriptor or owner.
    State(Error),
    /// Adapter read failed before the current descriptor was consumed.
    Read {
        /// Original destination descriptor slot.
        slot: u32,
        /// Original adapter failure.
        reason: E,
    },
    /// A copied descriptor could not be decoded or assigned an original owner.
    /// The offending slot and unmodified descriptor remain unconsumed.
    Descriptor {
        /// Original destination descriptor slot.
        slot: u32,
        /// The exact sixteen bytes returned by the original ring.
        wire: [u8; BYTES],
        /// Original decode or ownership failure.
        reason: Error,
    },
    /// A consumed terminal buffer could not be processed.
    Consume(E),
}

/// Finite acquired snapshot progress, including successful prefix on error.
#[derive(Debug, Eq, PartialEq)]
pub struct Poll<E> {
    /// Actual consumed descriptors, including empty records.
    pub descriptors: u32,
    /// Completed PPDUs, not descriptor count.
    pub ppdus: u32,
    /// More records remain in the acquired snapshot.
    pub more: bool,
    /// First fault. Read/state faults leave the offending record unconsumed;
    /// consumer faults occur after returning the copied batch slots.
    pub fault: Option<PollError<E>>,
}

/// Per-device independent monitor owner inventory.
///
/// Allocate three IDs per source entry as in the reference; rotate IDs instead of immediately
/// reusing a recently completed cookie. Firmware supplies no generation.
#[derive(Debug)]
pub struct Pool<T, S> {
    boot: BootIdentity,
    geometry: Geometry,
    storage: S,
    next: u32,
    live: u32,
    retired: bool,
    poisoned: bool,
    marker: core::marker::PhantomData<T>,
}

/// Restricted owner inventory access after consuming a terminal status batch.
///
/// The consumer may retire embedded capture references but
/// cannot publish new buffers, change ring cursors or drain the pool.
#[derive(Debug)]
pub struct Claims<'a, T> {
    slots: &'a mut [Slot<T>],
    live: &'a mut u32,
}

impl<T> Claims<'_, T> {
    fn take(&mut self, id: u32) -> Result<Buffer<T>, Error> {
        let slot = self
            .slots
            .get_mut(id as usize)
            .ok_or(Error::UnknownId(id))?;
        let buffer = slot.0.take().ok_or(Error::UnknownId(id))?;
        *self.live -= 1;
        Ok(ManuallyDrop::into_inner(buffer))
    }

    /// Retire the exact original monitor owner identified by a checked
    /// embedded capture reference.
    ///
    /// # Errors
    /// The ID is not outstanding, including duplicate references.
    pub fn capture(&mut self, address: PacketAddress) -> Result<Buffer<T>, Error> {
        self.take(address.id())
    }
}

/// Required host ID slots for the original source geometry.
/// # Errors
/// Invalid stride or ID count outside the 18-bit hardware domain.
pub fn slots(geometry: Geometry) -> Result<usize, Error> {
    if geometry.stride_words() != 4 {
        return Err(Error::Geometry);
    }
    let count = geometry.entries().checked_mul(3).ok_or(Error::Geometry)?;
    if count > ID_COUNT {
        return Err(Error::Geometry);
    }
    usize::try_from(count).map_err(|_| Error::Geometry)
}

impl<T, S: AsRef<[Slot<T>]> + AsMut<[Slot<T>]>> Pool<T, S> {
    /// Bind the original empty storage before publishing any descriptor.
    /// # Errors
    /// Invalid source geometry or backing storage.
    pub fn new(boot: BootIdentity, geometry: Geometry, storage: S) -> Result<Self, Error> {
        if storage.as_ref().len() != slots(geometry)?
            || storage.as_ref().iter().any(|slot| slot.0.is_some())
        {
            return Err(Error::Geometry);
        }
        Ok(Self {
            boot,
            geometry,
            storage,
            next: 0,
            live: 0,
            retired: false,
            poisoned: false,
            marker: core::marker::PhantomData,
        })
    }

    /// Exact number of outstanding original buffer owners.
    #[must_use = "inspect the number of outstanding buffer owners"]
    pub const fn live(&self) -> u32 {
        self.live
    }

    /// Unsettled supply debt. A consumed source descriptor does not reduce live ownership.
    #[must_use = "settle the actual refill debt"]
    pub const fn debt(&self) -> u32 {
        self.geometry.capacity() - self.live
    }

    fn vacant_id(&self) -> Result<u32, Error> {
        let count = self.geometry.entries() * 3;
        (0..count)
            .map(|offset| (self.next + offset) % count)
            .find(|&id| {
                self.storage
                    .as_ref()
                    .get(id as usize)
                    .is_some_and(|slot| slot.0.is_none())
            })
            .ok_or(Error::Exhausted)
    }

    /// Allocate, stage and publish a bounded prefix. Every written entry
    /// has its original owner installed before the source doorbell.
    /// An allocation/write failure still publishes the successful prefix.
    pub fn refill<B: SourceIo, A, W>(
        &mut self,
        ring: &mut Source<B>,
        limit: u32,
        mut allocate: impl FnMut() -> Result<Buffer<T>, A>,
        mut write: impl FnMut(&mut B, RingSlot, [u8; BYTES]) -> Result<(), W>,
    ) -> Refill<A, W> {
        let mut report = Refill {
            posted: 0,
            stop: None,
        };
        if self.retired || self.poisoned || ring.geometry() != self.geometry || ring.staged() != 0 {
            report.stop = Some(RefillStop::State(Error::Inactive));
            return report;
        }
        if let Err(error) = ring.refresh() {
            report.stop = Some(RefillStop::State(Error::Ring(error)));
            return report;
        }
        ring.reclaim_consumed();
        let count = limit.min(self.debt()).min(ring.free());
        for _ in 0..count {
            let id = match self.vacant_id() {
                Ok(id) => id,
                Err(error) => {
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
            let Ok(bytes) = source(buffer.window, id) else {
                report.stop = Some(RefillStop::State(Error::UnknownId(id)));
                break;
            };
            match ring.stage(|io, slot| write(io, slot, bytes)) {
                Ok(true) => {
                    self.storage.as_mut()[id as usize].0 = Some(ManuallyDrop::new(buffer));
                    self.live += 1;
                    self.next = (id + 1) % (self.geometry.entries() * 3);
                }
                Ok(false) => break,
                Err(error) => {
                    report.stop = Some(RefillStop::Write(error));
                    break;
                }
            }
        }
        report.posted = ring.publish();
        report
    }

    fn claim(&mut self, record: Completion) -> Result<Event<T>, Error> {
        let Completion::Buffer(record) = record else {
            return Ok(Event::Empty);
        };
        let buffer = self.claims().take(record.id)?;
        Ok(Event::Buffer { record, buffer })
    }

    fn claims(&mut self) -> Claims<'_, T> {
        Claims {
            slots: self.storage.as_mut(),
            live: &mut self.live,
        }
    }

    /// Consume a finite descriptor snapshot bounded independently of PPDU budget.
    /// Copy and claim records before release; invoke callbacks after returning
    /// descriptor slots. An invalid cookie never releases another buffer.
    pub fn poll<B: DestinationIo, E>(
        &mut self,
        ring: &mut Destination<B>,
        ppdu_limit: u32,
        descriptor_limit: u32,
        scratch: &mut [Option<Event<T>>],
        mut read: impl FnMut(&mut B, RingSlot) -> Result<[u8; BYTES], E>,
        mut consume: impl FnMut(&mut Claims<'_, T>, Event<T>) -> Result<(), E>,
    ) -> Poll<E> {
        let mut report = Poll {
            descriptors: 0,
            ppdus: 0,
            more: false,
            fault: None,
        };
        if self.retired
            || self.poisoned
            || ring.geometry().stride_words() != 4
            || scratch.is_empty()
            || scratch.iter().any(Option::is_some)
        {
            report.fault = Some(PollError::State(Error::Inactive));
            return report;
        }
        if ppdu_limit == 0 || descriptor_limit == 0 {
            return report;
        }
        let mut snapshot = match ring.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                report.fault = Some(PollError::State(Error::Ring(error)));
                return report;
            }
        };
        while report.ppdus < ppdu_limit
            && report.descriptors < descriptor_limit
            && snapshot.remaining() != 0
        {
            let remaining = (descriptor_limit - report.descriptors) as usize;
            let count = remaining.min(scratch.len());
            let batch = snapshot.batch(&mut scratch[..count], |io, slot| {
                let wire = read(io, slot).map_err(|reason| PollError::Read {
                    slot: slot.index(),
                    reason,
                })?;
                let invalid = |reason| PollError::Descriptor {
                    slot: slot.index(),
                    wire,
                    reason,
                };
                let record = destination(wire).map_err(invalid)?;
                let event = self.claim(record).map_err(invalid)?;
                if matches!(&event, Event::Buffer { record, .. } if record.end.completes_ppdu()) {
                    report.ppdus += 1;
                }
                Ok((event, report.ppdus == ppdu_limit))
            });
            let Ok(batch) = batch else {
                report.fault = Some(PollError::State(Error::Inactive));
                break;
            };
            report.descriptors += batch.copied;
            for record in scratch[..count].iter_mut().filter_map(Option::take) {
                if report.fault.is_none()
                    && let Err(error) = consume(&mut self.claims(), record)
                {
                    // The status owner has already been consumed. There is
                    // no safe replay of a partially interpreted capture chain.
                    self.poisoned = true;
                    report.fault = Some(PollError::Consume(error));
                }
            }
            if report.fault.is_some() {
                break;
            }
            if let Some(error) = batch.fault {
                report.fault = Some(error);
                break;
            }
            if batch.copied == 0 {
                break;
            }
        }
        report.more = snapshot.remaining() != 0;
        if !report.more && report.fault.is_none() {
            match ring.refresh() {
                Ok(_) => report.more = ring.available() != 0,
                Err(error) => report.fault = Some(PollError::State(Error::Ring(error))),
            }
        }
        report
    }

    /// Retire all remaining firmware-owned buffers after the physical group fence.
    /// # Errors
    /// The proof does not cover this original boot.
    pub fn drain(
        &mut self,
        proof: &Quiesced,
        mut retire: impl FnMut(Buffer<T>),
    ) -> Result<(), Error> {
        if !proof.contains(self.boot) {
            return Err(Error::Inactive);
        }
        self.retired = true;
        for slot in self.storage.as_mut() {
            if let Some(buffer) = slot.0.take() {
                retire(ManuallyDrop::into_inner(buffer));
            }
        }
        self.live = 0;
        Ok(())
    }
}
