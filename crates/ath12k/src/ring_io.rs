// SPDX-License-Identifier: GPL-2.0-only
//! Checked descriptor word access shared by native SRNG owners.
//!
//! The platform binds an exclusive descriptor region and its actual remote
//! pointer/doorbell before constructing a backend. All descriptor operations
//! stay within a single validated slot. Words are numerical little-endian
//! wire values; the adapter handles native memory byte order.

use crate::{
    ce_owner::{RxIo, StatusIo, TxIo},
    ce_wire,
    srng::{DestinationIo, Geometry, RemoteIo, Slot, SourceIo},
};

/// Failure to access one validated descriptor slot.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Requested byte range extends outside the descriptor.
    Extent,
    /// Slot index or word offset does not match the ring geometry.
    Slot,
    /// Byte count is not representable as complete descriptor words.
    Stride,
    /// Underlying exclusive memory access failed.
    Access(E),
}

/// Exclusive descriptor memory. A failed word write must not modify that
/// word. No publication or pointer updates are performed by this interface.
pub trait Words {
    /// Backend word-access failure.
    type Error;

    /// Size of the complete descriptor memory region in words.
    fn words(&self) -> u32;
    /// # Errors
    /// Invalid or inaccessible descriptor word.
    fn read_word(&mut self, index: u32) -> Result<u32, Self::Error>;
    /// # Errors
    /// Invalid or inaccessible descriptor word, before writing it.
    fn write_word(&mut self, index: u32, value: u32) -> Result<(), Self::Error>;
}

#[derive(Debug)]
struct Descriptors<M> {
    geometry: Geometry,
    memory: M,
}

impl<M: Words> Descriptors<M> {
    const fn new(geometry: Geometry, memory: M) -> Self {
        Self { geometry, memory }
    }

    fn range(
        &self,
        slot: Slot,
        offset: u32,
        bytes: usize,
    ) -> Result<core::ops::Range<u32>, Error<M::Error>> {
        let stride = self.geometry.stride_words();
        if slot.index() >= self.geometry.entries() || slot.offset_words() != slot.index() * stride {
            return Err(Error::Slot);
        }
        if !bytes.is_multiple_of(4) {
            return Err(Error::Stride);
        }
        let count = u32::try_from(bytes / 4).map_err(|_| Error::Extent)?;
        if offset > stride || count > stride - offset {
            return Err(Error::Extent);
        }
        let start = slot.offset_words() + offset;
        Ok(start..start + count)
    }

    fn write(&mut self, slot: Slot, offset: u32, bytes: &[u8]) -> Result<(), Error<M::Error>> {
        let range = self.range(slot, offset, bytes.len())?;
        let (words, _) = bytes.as_chunks::<4>();
        for (index, word) in range.zip(words) {
            self.memory
                .write_word(index, u32::from_le_bytes(*word))
                .map_err(Error::Access)?;
        }
        Ok(())
    }

    fn read(&mut self, slot: Slot, offset: u32, bytes: &mut [u8]) -> Result<(), Error<M::Error>> {
        let range = self.range(slot, offset, bytes.len())?;
        let (words, _) = bytes.as_chunks_mut::<4>();
        for (index, word) in range.zip(words) {
            *word = self
                .memory
                .read_word(index)
                .map_err(Error::Access)?
                .to_le_bytes();
        }
        Ok(())
    }

    const fn require_stride(&self, bytes: u32) -> Result<(), Error<M::Error>> {
        if self.geometry.stride_words() != bytes / 4 {
            return Err(Error::Stride);
        }
        Ok(())
    }
}

/// Reset through the original pointer and its exclusive descriptor storage.
/// The actual platform validates both original allocations and mapping.
pub trait Restore<M, C: ?Sized> {
    /// Platform access failure.
    type Error;

    /// # Errors
    /// Failed reconstruction retains the original memory and pointer.
    fn restore_for_recovery(
        &mut self,
        memory: &mut M,
        permit: &crate::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        context: &C,
    ) -> Result<crate::srng_hw::restore::Progress, crate::srng_hw::restore::Error<Self::Error>>;
}

/// Host-managed ring with a physical disable operation.
pub trait Reset<M, C: ?Sized>: Restore<M, C> {
    /// # Errors
    /// Invalid original owner or uncertain physical access.
    fn disable_for_recovery(
        &mut self,
        memory: &mut M,
        permit: &crate::htt::umac_recovery::StagePermit,
        context: &C,
    ) -> Result<u64, crate::srng_hw::restore::Error<Self::Error>>;
}

/// Host-produced ring with a prevalidated descriptor region and source pointer.
#[derive(Debug)]
pub struct Source<M, P> {
    descriptors: Descriptors<M>,
    pointer: P,
}

impl<M: Words, P: SourceIo> Source<M, P> {
    /// # Errors
    /// The mapped descriptor extent must match the ring exactly.
    /// A rejected input retains both original resource owners.
    pub fn new(geometry: Geometry, input: &mut Option<(M, P)>) -> Result<Self, Error<M::Error>> {
        let (memory, _) = input.as_ref().ok_or(Error::Extent)?;
        if memory.words() != geometry.words() {
            return Err(Error::Extent);
        }
        let (memory, pointer) = input.take().ok_or(Error::Extent)?;
        Ok(Self {
            descriptors: Descriptors::new(geometry, memory),
            pointer,
        })
    }

    /// Recover the descriptor and pointer resources after owner retirement.
    #[must_use = "retain both original hardware resource owners"]
    pub fn into_parts(self) -> (M, P) {
        (self.descriptors.memory, self.pointer)
    }

    /// Write part or all of a private descriptor without publishing it.
    ///
    /// # Errors
    /// Rejects inconsistent slot geometry, out-of-slot writes and adapter errors.
    pub fn write(
        &mut self,
        slot: Slot,
        offset_words: u32,
        bytes: &[u8],
    ) -> Result<(), Error<M::Error>> {
        self.descriptors.write(slot, offset_words, bytes)
    }
}

impl<M: Words, P: SourceIo + Reset<M, C>, C: ?Sized> crate::srng::ResetIo<C> for Source<M, P> {
    fn disable_for_recovery(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        context: &C,
    ) -> Result<u64, crate::srng_hw::restore::Error<Self::ResetError>> {
        self.pointer
            .disable_for_recovery(&mut self.descriptors.memory, permit, context)
    }
}

impl<M: Words, P: SourceIo + Restore<M, C>, C: ?Sized> crate::srng::RestoreIo<C> for Source<M, P> {
    type ResetError = P::Error;

    fn restore_for_recovery(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        context: &C,
    ) -> Result<crate::srng_hw::restore::Progress, crate::srng_hw::restore::Error<Self::ResetError>>
    {
        self.pointer.restore_for_recovery(
            &mut self.descriptors.memory,
            permit,
            group_ready_ns,
            context,
        )
    }
}

impl<M, P: SourceIo> RemoteIo for Source<M, P> {
    fn read_remote(&mut self) -> u32 {
        self.pointer.read_remote()
    }

    fn acquire_remote(&mut self) {
        self.pointer.acquire_remote();
    }
}

impl<M, P: SourceIo> SourceIo for Source<M, P> {
    fn publish_head(&mut self, offset_words: u32) {
        self.pointer.publish_head(offset_words);
    }
}

impl<M: Words, P: SourceIo> TxIo for Source<M, P> {
    type Error = Error<M::Error>;

    fn write_source(
        &mut self,
        slot: Slot,
        prefix: &[u8; ce_wire::SOURCE_PREFIX_BYTES],
    ) -> Result<(), Self::Error> {
        self.descriptors.require_stride(ce_wire::SOURCE_BYTES)?;
        self.write(slot, 0, prefix)
    }
}

impl<M: Words, P: SourceIo> RxIo for Source<M, P> {
    type Error = Error<M::Error>;

    fn write_destination(&mut self, slot: Slot, descriptor: [u8; 8]) -> Result<(), Self::Error> {
        self.descriptors
            .require_stride(ce_wire::DESTINATION_BYTES)?;
        self.write(slot, 0, &descriptor)
    }
}

/// Hardware-produced ring with a prevalidated descriptor region and tail.
#[derive(Debug)]
pub struct Destination<M, P> {
    descriptors: Descriptors<M>,
    pointer: P,
}

impl<M: Words, P: DestinationIo> Destination<M, P> {
    /// # Errors
    /// The mapped descriptor extent must match the ring exactly.
    /// A rejected input retains both original resource owners.
    pub fn new(geometry: Geometry, input: &mut Option<(M, P)>) -> Result<Self, Error<M::Error>> {
        let (memory, _) = input.as_ref().ok_or(Error::Extent)?;
        if memory.words() != geometry.words() {
            return Err(Error::Extent);
        }
        let (memory, pointer) = input.take().ok_or(Error::Extent)?;
        Ok(Self {
            descriptors: Descriptors::new(geometry, memory),
            pointer,
        })
    }

    /// Recover the descriptor and pointer resources after owner retirement.
    #[must_use = "retain both original hardware resource owners"]
    pub fn into_parts(self) -> (M, P) {
        (self.descriptors.memory, self.pointer)
    }

    /// Read only the acquired descriptor, never a borrowed DMA slice.
    ///
    /// # Errors
    /// Rejects inconsistent slot geometry, out-of-slot reads and adapter errors.
    pub fn read(
        &mut self,
        slot: Slot,
        offset_words: u32,
        bytes: &mut [u8],
    ) -> Result<(), Error<M::Error>> {
        self.descriptors.read(slot, offset_words, bytes)
    }

    /// Update a host-owned acquired descriptor before returning its slot.
    ///
    /// # Errors
    /// Rejects inconsistent slot geometry, out-of-slot writes and adapter errors.
    pub fn write(
        &mut self,
        slot: Slot,
        offset_words: u32,
        bytes: &[u8],
    ) -> Result<(), Error<M::Error>> {
        self.descriptors.write(slot, offset_words, bytes)
    }
}

impl<M: Words, P: DestinationIo + Reset<M, C>, C: ?Sized> crate::srng::ResetIo<C>
    for Destination<M, P>
{
    fn disable_for_recovery(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        context: &C,
    ) -> Result<u64, crate::srng_hw::restore::Error<Self::ResetError>> {
        self.pointer
            .disable_for_recovery(&mut self.descriptors.memory, permit, context)
    }
}

impl<M: Words, P: DestinationIo + Restore<M, C>, C: ?Sized> crate::srng::RestoreIo<C>
    for Destination<M, P>
{
    type ResetError = P::Error;

    fn restore_for_recovery(
        &mut self,
        permit: &crate::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        context: &C,
    ) -> Result<crate::srng_hw::restore::Progress, crate::srng_hw::restore::Error<Self::ResetError>>
    {
        self.pointer.restore_for_recovery(
            &mut self.descriptors.memory,
            permit,
            group_ready_ns,
            context,
        )
    }
}

impl<M, P: DestinationIo> RemoteIo for Destination<M, P> {
    fn read_remote(&mut self) -> u32 {
        self.pointer.read_remote()
    }

    fn acquire_remote(&mut self) {
        self.pointer.acquire_remote();
    }
}

impl<M, P: DestinationIo> DestinationIo for Destination<M, P> {
    fn publish_tail(&mut self, offset_words: u32) {
        self.pointer.publish_tail(offset_words);
    }
}

impl<M: Words, P: DestinationIo> crate::dp_poll::Io for Destination<M, P> {
    type Error = Error<M::Error>;

    fn read_entry(&mut self, slot: Slot, output: &mut [u8]) -> Result<(), Self::Error> {
        let bytes = u32::try_from(output.len()).map_err(|_| Error::Extent)?;
        self.descriptors.require_stride(bytes)?;
        self.read(slot, 0, output)
    }
}

impl<M: Words, P: DestinationIo> StatusIo for Destination<M, P> {
    type Error = Error<M::Error>;

    fn read_status(&mut self, slot: Slot) -> Result<[u8; 16], Self::Error> {
        self.descriptors.require_stride(ce_wire::STATUS_BYTES)?;
        let mut bytes = [0; 16];
        self.read(slot, 0, &mut bytes)?;
        Ok(bytes)
    }

    fn clear_length(&mut self, slot: Slot, flags: [u8; 4]) -> Result<(), Self::Error> {
        self.descriptors.require_stride(ce_wire::STATUS_BYTES)?;
        self.write(slot, 0, &flags)
    }
}
