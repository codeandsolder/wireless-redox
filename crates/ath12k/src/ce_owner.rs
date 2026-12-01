// SPDX-License-Identifier: GPL-2.0-only
//! Copy-engine streaming DMA ownership, sharing the SRNG cursor layer.
//!
//! The backend owns initialized coherent descriptor rings and DMA/MMIO
//! barriers. The caller serializes pipe operations and retains the mapping
//! through retirement. CE TX completion retires DMA, not HTC credits.
//! RX destination consumption alone never retires a buffer.

use core::{mem::ManuallyDrop, num::NonZeroU16};

use crate::{
    ce_profile::HostPipe,
    ce_wire::{self, Window},
    srng::{self, Destination, DestinationIo, Geometry, Slot, Source, SourceIo},
    transport::BootIdentity,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    pub boot: BootIdentity,
    pub pipe: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongPipe,
    Inactive,
    Geometry,
    Occupied,
    MissingOwner,
    MissingInput,
    StatusBeyondPublished,
    Length,
    Ring(srng::Error),
}

impl From<srng::Error> for Error {
    fn from(error: srng::Error) -> Self {
        Self::Ring(error)
    }
}

#[derive(Debug)]
pub struct Buffer<T> {
    window: Window,
    owner: T,
}

impl<T> Buffer<T> {
    pub const fn new(window: Window, owner: T) -> Self {
        Self { window, owner }
    }

    #[must_use = "retain the exact DMA mapping"]
    pub const fn window(&self) -> Window {
        self.window
    }

    #[must_use = "recover the original packet and mapping owner"]
    pub fn into_owner(self) -> T {
        self.owner
    }
}

/// A slot's owner must not drop implicitly while the hardware can access it.
#[derive(Debug)]
pub struct OwnerSlot<T>(Option<ManuallyDrop<Buffer<T>>>);

impl<T> Default for OwnerSlot<T> {
    fn default() -> Self {
        Self(None)
    }
}

impl<T> OwnerSlot<T> {
    #[must_use = "observe the slot's ownership without transferring it"]
    pub const fn occupied(&self) -> bool {
        self.0.is_some()
    }

    fn take(&mut self) -> Option<Buffer<T>> {
        self.0.take().map(ManuallyDrop::into_inner)
    }
}

/// The source ring backend writes the source descriptor prefix without
/// altering the fourth word. Failure must not publish the descriptor.
pub trait TxIo: SourceIo {
    type Error;
    fn write_source(
        &mut self,
        slot: Slot,
        prefix: &[u8; ce_wire::SOURCE_PREFIX_BYTES],
    ) -> Result<(), Self::Error>;
}

/// Host-produced receive-buffer ring backend.
pub trait RxIo: SourceIo {
    type Error;
    fn write_destination(&mut self, slot: Slot, descriptor: &[u8; 8]) -> Result<(), Self::Error>;
}

/// Hardware-produced RX status ring backend. Read the flags word once
/// after acquire; clearing writes just that word before release.
pub trait StatusIo: DestinationIo {
    type Error;
    fn read_status(&mut self, slot: Slot) -> Result<[u8; 16], Self::Error>;
    fn clear_length(&mut self, slot: Slot, flags: [u8; 4]);
}

#[derive(Debug, Eq, PartialEq)]
pub enum IoError<E> {
    Owner(Error),
    Io(E),
}

impl<E> From<Error> for IoError<E> {
    fn from(error: Error) -> Self {
        Self::Owner(error)
    }
}

#[derive(Debug)]
struct Posted<'a, T, B> {
    identity: Identity,
    ring: Source<B>,
    slots: &'a mut [OwnerSlot<T>],
    max_bytes: NonZeroU16,
    active: bool,
}

impl<'a, T, B: SourceIo> Posted<'a, T, B> {
    fn new(
        identity: Identity,
        io: B,
        slots: &'a mut [OwnerSlot<T>],
        entries: u32,
        stride: u32,
        max_bytes: u32,
    ) -> Result<Self, Error> {
        let max_bytes = NonZeroU16::new(u16::try_from(max_bytes).map_err(|_| Error::Geometry)?)
            .ok_or(Error::Geometry)?;
        let entries = entries.checked_next_power_of_two().ok_or(Error::Geometry)?;
        let geometry = Geometry::new(entries, stride)?;
        if usize::try_from(entries).ok() != Some(slots.len())
            || slots.iter().any(OwnerSlot::occupied)
        {
            return Err(Error::Geometry);
        }
        Ok(Self {
            identity,
            ring: Source::new(geometry, io),
            slots,
            max_bytes,
            active: true,
        })
    }

    fn live(&self, identity: Identity) -> Result<(), Error> {
        if identity != self.identity {
            return Err(Error::WrongPipe);
        }
        if !self.active {
            return Err(Error::Inactive);
        }
        Ok(())
    }

    fn stage<E>(
        &mut self,
        identity: Identity,
        input: &mut Option<Buffer<T>>,
        receive: bool,
        write: impl FnOnce(&mut B, Slot, Window) -> Result<(), E>,
    ) -> Result<bool, IoError<E>> {
        self.live(identity)?;
        let window = input.as_ref().ok_or(Error::MissingInput)?.window;
        if (receive && window.bytes() < self.max_bytes.get())
            || (!receive && window.bytes() > self.max_bytes.get())
        {
            return Err(Error::Length.into());
        }
        let slots = &mut self.slots;
        self.ring.stage(|io, slot| {
            let storage = slots
                .get_mut(usize::try_from(slot.index()).map_err(|_| Error::Geometry)?)
                .ok_or(Error::Geometry)?;
            if storage.occupied() {
                return Err(Error::Occupied.into());
            }
            write(io, slot, window).map_err(IoError::Io)?;
            storage.0 = input.take().map(ManuallyDrop::new);
            Ok(())
        })
    }

    fn publish(&mut self, identity: Identity) -> Result<u32, Error> {
        self.live(identity)?;
        Ok(self.ring.publish())
    }

    fn refresh(&mut self, identity: Identity) -> Result<u32, Error> {
        self.live(identity)?;
        Ok(self.ring.refresh()?)
    }

    fn stop(&mut self, identity: Identity) -> Result<(), Error> {
        if identity != self.identity {
            return Err(Error::WrongPipe);
        }
        self.active = false;
        Ok(())
    }

    fn drain(&mut self, identity: Identity, index: usize) -> Result<Option<Buffer<T>>, Error> {
        if identity != self.identity {
            return Err(Error::WrongPipe);
        }
        if self.active {
            return Err(Error::Inactive);
        }
        Ok(self.slots.get_mut(index).ok_or(Error::Geometry)?.take())
    }
}

/// One CE TX pipe; source-tail progress is the terminal DMA completion.
#[derive(Debug)]
pub struct Tx<'a, T, B> {
    posted: Posted<'a, T, B>,
    byte_swap: bool,
}

impl<'a, T, B: TxIo> Tx<'a, T, B> {
    /// # Errors
    /// Requires initialized source geometry and empty owner storage matching
    /// the host pipe's configured source count and maximum buffer size.
    pub fn new(
        identity: Identity,
        profile: HostPipe,
        io: B,
        slots: &'a mut [OwnerSlot<T>],
    ) -> Result<Self, Error> {
        Ok(Self {
            posted: Posted::new(
                identity,
                io,
                slots,
                profile.source_entries,
                ce_wire::SOURCE_BYTES,
                profile.max_bytes,
            )?,
            byte_swap: profile.flags & 2 != 0,
        })
    }

    /// Stage a contiguous transfer; the input remains owned by the caller
    /// on full ring or error. Batch by staging several entries before publish.
    ///
    /// # Errors
    /// Rejects wrong pipe, invalid length, occupied slots and write failures.
    pub fn stage(
        &mut self,
        identity: Identity,
        input: &mut Option<Buffer<T>>,
        transfer_id: u16,
    ) -> Result<bool, IoError<B::Error>> {
        let swap = self.byte_swap;
        self.posted
            .stage(identity, input, false, |io, slot, window| {
                io.write_source(slot, &window.source(transfer_id, swap))
            })
    }

    /// # Errors
    /// Requires the active pipe identity.
    pub fn publish(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.publish(identity)
    }

    /// # Errors
    /// Rejects invalid source-tail progress or stale pipe identity.
    pub fn refresh(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.refresh(identity)
    }

    /// Retire one consumed transfer. HTC credits remain with HTC.
    ///
    /// # Errors
    /// Rejects stale pipe identity or missing descriptor owner.
    pub fn complete(&mut self, identity: Identity) -> Result<Option<Buffer<T>>, Error> {
        self.posted.live(identity)?;
        let mut result = None;
        let slots = &mut self.posted.slots;
        self.posted.ring.reclaim(|_, slot| {
            result = Some(
                slots
                    .get_mut(usize::try_from(slot.index()).map_err(|_| Error::Geometry)?)
                    .ok_or(Error::Geometry)?
                    .take()
                    .ok_or(Error::MissingOwner)?,
            );
            Ok::<(), Error>(())
        })?;
        Ok(result)
    }

    /// # Errors
    /// Rejects a stale pipe identity. Does not authorize DMA release.
    pub fn stop(&mut self, identity: Identity) -> Result<(), Error> {
        self.posted.stop(identity)
    }

    /// Drain after the platform has stopped the hardware, DMA and callbacks.
    ///
    /// # Errors
    /// Requires the stopped pipe identity and valid slot index.
    pub fn drain_quiesced(
        &mut self,
        identity: Identity,
        index: usize,
    ) -> Result<Option<Buffer<T>>, Error> {
        self.posted.drain(identity, index)
    }
}

#[derive(Debug)]
pub struct Received<T> {
    pub buffer: Buffer<T>,
    pub status: ce_wire::Status,
    max_bytes: NonZeroU16,
}

impl<T> Received<T> {
    /// Reject zero or oversized data but still return the original DMA owner
    /// for unmap/recycle. The adapter synchronizes before reading any data.
    #[must_use = "only valid completed bytes may be exposed to HTC"]
    pub const fn valid_length(&self) -> Option<NonZeroU16> {
        let length = self.status.length();
        if length > self.buffer.window.bytes() || length > self.max_bytes.get() {
            None
        } else {
            NonZeroU16::new(length)
        }
    }
}

/// RX buffer source and completion status ring. Owner reuse is constrained
/// by both destination consumption and FIFO status completion.
#[derive(Debug)]
pub struct Rx<'a, T, B, S> {
    posted: Posted<'a, T, B>,
    status: Destination<S>,
}

impl<'a, T, B: RxIo, S: StatusIo> Rx<'a, T, B, S> {
    /// # Errors
    /// Requires matching destination/status geometry and empty storage.
    pub fn new(
        identity: Identity,
        profile: HostPipe,
        io: B,
        status_io: S,
        slots: &'a mut [OwnerSlot<T>],
    ) -> Result<Self, Error> {
        let entries = profile
            .destination_entries
            .checked_next_power_of_two()
            .ok_or(Error::Geometry)?;
        if entries < 3 {
            return Err(Error::Geometry);
        }
        let status_geometry = Geometry::new(entries, ce_wire::STATUS_BYTES)?;
        Ok(Self {
            posted: Posted::new(
                identity,
                io,
                slots,
                entries,
                ce_wire::DESTINATION_BYTES,
                profile.max_bytes,
            )?,
            status: Destination::new(status_geometry, status_io),
        })
    }

    /// Retain the original CE `nentries - 2` receive target, independent of
    /// how far hardware has consumed destination descriptors.
    #[must_use = "bound replenishment to the original receive capacity"]
    pub const fn needed(&self) -> u32 {
        self.posted
            .ring
            .free()
            .saturating_sub(1 + self.status.processed())
    }

    /// # Errors
    /// Rejects stale pipe identity, invalid extent and descriptor write error.
    pub fn stage(
        &mut self,
        identity: Identity,
        input: &mut Option<Buffer<T>>,
    ) -> Result<bool, IoError<B::Error>> {
        self.posted.live(identity)?;
        if self.needed() == 0 {
            return Ok(false);
        }
        self.posted
            .stage(identity, input, true, |io, slot, window| {
                io.write_destination(slot, &window.destination())
            })
    }

    /// # Errors
    /// Requires active pipe identity.
    pub fn publish(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.publish(identity)
    }

    /// Acquire status and destination progress. A status may become visible
    /// before the destination pointer update; wait without consuming it.
    ///
    /// # Errors
    /// Rejects invalid remote progress or stale identity.
    pub fn refresh(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.live(identity)?;
        let count = self.status.refresh()?;
        if self.status.available() > self.posted.ring.outstanding() {
            self.posted.stop(identity)?;
            return Err(Error::StatusBeyondPublished);
        }
        self.posted.refresh(identity)?;
        Ok(count)
    }

    /// Consume a paired status and FIFO buffer owner. A failed status read
    /// leaves both cursors unchanged; malformed lengths still retire owners.
    ///
    /// # Errors
    /// Rejects stale pipe identity, missing owners and status read failures.
    pub fn complete(
        &mut self,
        identity: Identity,
    ) -> Result<Option<Received<T>>, IoError<S::Error>> {
        self.posted.live(identity)?;
        if self.status.available() == 0 {
            return Ok(None);
        }
        let mut result = None;
        let max_bytes = self.posted.max_bytes;
        let status_ring = &mut self.status;
        let slots = &mut self.posted.slots;
        self.posted.ring.reclaim(|_, slot| {
            let storage = slots
                .get_mut(usize::try_from(slot.index()).map_err(|_| Error::Geometry)?)
                .ok_or(Error::Geometry)?;
            if !storage.occupied() {
                return Err(Error::MissingOwner.into());
            }
            let consumed = status_ring.consume(|io, status_slot| {
                let status =
                    ce_wire::Status::decode(io.read_status(status_slot).map_err(IoError::Io)?);
                let buffer = storage.take().ok_or(Error::MissingOwner)?;
                io.clear_length(status_slot, status.cleared_flags());
                result = Some(Received {
                    buffer,
                    status,
                    max_bytes,
                });
                Ok::<(), IoError<S::Error>>(())
            })?;
            if !consumed {
                return Err(Error::MissingOwner.into());
            }
            Ok::<(), IoError<S::Error>>(())
        })?;
        Ok(result)
    }

    /// # Errors
    /// Requires the active pipe identity. Publish status tail only after all
    /// status reads and length clears are complete.
    pub fn release(&mut self, identity: Identity) -> Result<u32, Error> {
        self.posted.live(identity)?;
        Ok(self.status.release())
    }

    /// # Errors
    /// Rejects stale identity. Does not authorize DMA release.
    pub fn stop(&mut self, identity: Identity) -> Result<(), Error> {
        self.posted.stop(identity)
    }

    /// # Errors
    /// Requires actual external quiescence, stopped pipe and valid slot index.
    pub fn drain_quiesced(
        &mut self,
        identity: Identity,
        index: usize,
    ) -> Result<Option<Buffer<T>>, Error> {
        self.posted.drain(identity, index)
    }
}
