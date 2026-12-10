// SPDX-License-Identifier: GPL-2.0-only
//! Native direct-buffer ownership, independent of RX packet completion.
//!
//! The descriptor tail releases ring space, not DMA mappings. WMI release
//! events transfer mappings only after the entire batch has been validated.
use crate::{
    ce_owner::RxIo,
    platform_lifecycle::Quiesced,
    srng::{self, Source},
    transport::Radio,
};
use core::mem::ManuallyDrop;

pub mod cfr;
/// Original Gen3 spectral DMA report framing.
pub mod spectral;
pub mod wire;

/// Direct-ring consumer identifiers in firmware capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Module {
    /// Spectral samples.
    Spectral = 0,
    /// Channel frequency response.
    Cfr = 1,
    /// Standalone sounding compressed feedback and channel quality.
    Sounding = 2,
}

impl Module {
    /// Decode a qualified module.
    ///
    /// # Errors
    /// Unsupported module identifier.
    pub const fn parse(raw: u32) -> Result<Self, Error> {
        match raw {
            0 => Ok(Self::Spectral),
            1 => Ok(Self::Cfr),
            2 => Ok(Self::Sounding),
            _ => Err(Error::Wire),
        }
    }
}

/// Direct-ring admission and release errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid capability, extent or ring dimensions.
    Geometry,
    /// Malformed or unsupported wire record.
    Wire,
    /// Wrong device, epoch, radio or module.
    Identity,
    /// No available descriptor or owner slot.
    Full,
    /// All available cookie generations have been used.
    Exhausted,
    /// Unknown, duplicate or mismatched release.
    Release,
    /// Ring stopped accepting new buffers.
    Stopped,
    /// Invalid remote descriptor progress.
    Ring(srng::Error),
}

/// Failed posting never transfers the original mapping.
#[derive(Debug, Eq, PartialEq)]
pub enum PostError<E> {
    /// Ownership or geometry failure.
    Owner(Error),
    /// Descriptor write failed before publication.
    Io(E),
}

/// Uniquely owned original streaming mapping and its physical extent.
#[derive(Debug)]
pub struct Buffer<T> {
    /// DMA address.
    pub address: u64,
    /// Mapped length.
    pub bytes: u32,
    /// Original resource.
    pub owner: T,
}

/// A reusable owner slot. Posted mappings are deliberately not dropped
/// until exact firmware release or a physical quiescence proof.
#[derive(Debug)]
pub struct Slot<T> {
    buffer: Option<ManuallyDrop<Buffer<T>>>,
    cookie: Option<u32>,
    marked: bool,
}

impl<T> Default for Slot<T> {
    fn default() -> Self {
        Self {
            buffer: None,
            cookie: None,
            marked: false,
        }
    }
}

/// A released buffer and its exact original descriptor identity.
/// The adapter must synchronize/unmap the original mapping for CPU access.
#[derive(Debug)]
pub struct Released<T> {
    /// Original streaming mapping.
    pub buffer: Buffer<T>,
    /// Exact returned address and cookie.
    pub descriptor: wire::Descriptor,
}

/// Ring scoped by boot, radio and module. Owns the existing SRNG cursor,
/// not an independent hardware pointer implementation.
#[derive(Debug)]
pub struct Owner<'a, B, T> {
    source: ManuallyDrop<Source<B>>,
    radio: Radio,
    cap: wire::Capability,
    slots: &'a mut [Slot<T>],
    config: wire::Config,
    next: usize,
    stopped: bool,
}

// Stock Wave7 qca_ol.ko posts bits 12..30 and extracts exactly 19 bits.
const COOKIE_LIMIT: u32 = 1 << 19;
// The OEM host uses 32-bit DMA addresses. A wider native DMA aperture
// must be separately qualified; firmware clears upper-word bit 5.
const DMA_LIMIT: u64 = 1 << 32;

impl<'a, B: RxIo, T> Owner<'a, B, T> {
    /// Bind an exclusively initialized source ring and empty caller storage.
    /// Use the original Wave7 19-bit context namespace and 32-bit DMA
    /// aperture. Radio identity comes from the original ingress, not a
    /// synthetic PDEV prefix. No cookie repeats in this owner incarnation.
    /// Reinitialization requires a new fenced boot.
    ///
    /// # Errors
    /// Invalid capability, radio, ring, or owner inventory.
    pub fn new(
        source: &mut Option<Source<B>>,
        radio: Radio,
        cap: wire::Capability,
        config: wire::Config,
        slots: &'a mut [Slot<T>],
    ) -> Result<Self, Error> {
        config.encode(cap)?;
        let ring = source.as_ref().ok_or(Error::Geometry)?;
        if cap.pdev != radio.firmware_pdev
            || !dma_extent(config.base, u64::from(config.entries) * 8)
            || !dma_extent(config.head, 4)
            || !dma_extent(config.tail, 4)
            || ring.geometry().stride_words() != 2
            || ring.geometry().entries() != config.entries
            || ring.outstanding() != 0
            || ring.staged() != 0
            || slots.len() != ring.geometry().capacity() as usize
            || slots.len() >= COOKIE_LIMIT as usize
            || slots
                .iter()
                .any(|slot| slot.buffer.is_some() || slot.cookie.is_some() || slot.marked)
        {
            return Err(Error::Geometry);
        }
        Ok(Self {
            source: ManuallyDrop::new(source.take().ok_or(Error::Geometry)?),
            radio,
            cap,
            slots,
            config,
            next: 0,
            stopped: false,
        })
    }

    /// Stop posting; previously published mappings remain owned.
    pub const fn stop(&mut self) {
        self.stopped = true;
    }

    /// Observe device consumption of descriptors, not mapping completion.
    ///
    /// # Errors
    /// Malformed remote pointer.
    pub fn refresh(&mut self) -> Result<u32, Error> {
        self.source.refresh().map_err(Error::Ring)?;
        Ok(self.source.reclaim_consumed())
    }

    /// Post a mapping and publish only after recording the owner.
    /// Failed publication leaves the caller's input intact.
    ///
    /// # Errors
    /// Capacity, mapping geometry, exhausted cookie namespace or backend error.
    pub fn post(
        &mut self,
        input: &mut Option<Buffer<T>>,
    ) -> Result<wire::Descriptor, PostError<B::Error>> {
        let buffer = input.as_ref().ok_or(PostError::Owner(Error::Geometry))?;
        self.validate_buffer(buffer).map_err(PostError::Owner)?;
        let (index, cookie) = self.available().map_err(PostError::Owner)?;
        let descriptor = wire::Descriptor {
            address: buffer.address,
            cookie,
            manager: 0,
        };
        let bytes = descriptor.encode().map_err(PostError::Owner)?;
        if !self
            .source
            .stage(|io, slot| io.write_destination(slot, bytes))
            .map_err(PostError::Io)?
        {
            return Err(PostError::Owner(Error::Full));
        }
        let slot = &mut self.slots[index];
        slot.cookie = Some(cookie);
        slot.buffer = input.take().map(ManuallyDrop::new);
        self.next = (index + 1) % self.slots.len();
        self.source.publish();
        Ok(descriptor)
    }

    fn validate_buffer(&self, buffer: &Buffer<T>) -> Result<(), Error> {
        if self.stopped {
            return Err(Error::Stopped);
        }
        if buffer.bytes != self.config.bytes
            || !buffer.address.is_multiple_of(u64::from(self.cap.alignment))
            || !dma_extent(buffer.address, u64::from(buffer.bytes))
        {
            return Err(Error::Geometry);
        }
        let end = buffer.address + u64::from(buffer.bytes);
        let ring_end = self.config.base + u64::from(self.config.entries) * 8;
        if [
            (self.config.base, ring_end),
            (self.config.head, self.config.head + 4),
            (self.config.tail, self.config.tail + 4),
        ]
        .iter()
        .any(|&(start, stop)| buffer.address < stop && start < end)
        {
            return Err(Error::Geometry);
        }
        if self
            .slots
            .iter()
            .filter_map(|s| s.buffer.as_ref())
            .any(|b| buffer.address < b.address + u64::from(b.bytes) && b.address < end)
        {
            return Err(Error::Geometry);
        }
        Ok(())
    }

    fn available(&self) -> Result<(usize, u32), Error> {
        let len = self.slots.len();
        let stride = u32::try_from(len).map_err(|_| Error::Geometry)?;
        let mut exhausted = false;
        for i in 0..len {
            let index = (self.next + i) % len;
            let slot = &self.slots[index];
            if slot.buffer.is_some() {
                continue;
            }
            let cookie = slot
                .cookie
                .map_or(u32::try_from(index).map_err(|_| Error::Geometry)?, |c| {
                    c + stride
                });
            if cookie < COOKIE_LIMIT {
                return Ok((index, cookie));
            }
            exhausted = true;
        }
        Err(if exhausted {
            Error::Exhausted
        } else {
            Error::Full
        })
    }

    fn lookup(&self, descriptor: wire::Descriptor) -> Result<usize, Error> {
        let cookie = descriptor.cookie;
        let index = cookie as usize % self.slots.len();
        let slot = &self.slots[index];
        if cookie >= COOKIE_LIMIT
            || descriptor.manager != 0
            || slot.cookie != Some(cookie)
            || slot.marked
            || slot
                .buffer
                .as_ref()
                .is_none_or(|b| b.address != descriptor.address)
        {
            return Err(Error::Release);
        }
        Ok(index)
    }

    /// Atomically validate the batch before delivering any original mapping.
    /// Event ingestion must attach the actual boot identity, not the current
    /// boot inferred after deferred processing. Delivery is infallible.
    ///
    /// # Errors
    /// Wrong identity, duplicate, stale or mismatched address/context.
    pub fn release(
        &mut self,
        radio: Radio,
        event: wire::Release<'_>,
        mut deliver: impl FnMut(Released<T>, wire::Metadata<'_>),
    ) -> Result<(), Error> {
        if radio != self.radio
            || event.pdev != radio.firmware_pdev
            || event.module != self.cap.module
        {
            return Err(Error::Identity);
        }
        for desc in event.descriptors() {
            match self.lookup(desc) {
                Ok(index) => self.slots[index].marked = true,
                Err(error) => {
                    for slot in &mut *self.slots {
                        slot.marked = false;
                    }
                    return Err(error);
                }
            }
        }
        for (descriptor, metadata) in event.descriptors().zip(event.metadata()) {
            let index = descriptor.cookie as usize % self.slots.len();
            let slot = &mut self.slots[index];
            slot.marked = false;
            if let Some(buffer) = slot.buffer.take() {
                deliver(
                    Released {
                        buffer: ManuallyDrop::into_inner(buffer),
                        descriptor,
                    },
                    metadata,
                );
            }
        }
        Ok(())
    }

    /// Drain all still-posted owners only after the physical producer fence.
    /// Also returns the original ring backend; the retired owner cannot post.
    ///
    /// # Errors
    /// Fence does not cover this boot. The original owner is retained.
    pub fn retire(
        owner: &mut Option<Self>,
        proof: &Quiesced,
        mut deliver: impl FnMut(Buffer<T>),
    ) -> Result<B, Error> {
        if !owner.as_ref().is_some_and(|o| proof.contains(o.radio.boot)) {
            return Err(Error::Identity);
        }
        let owner = owner.take().ok_or(Error::Identity)?;
        for slot in owner.slots {
            if let Some(buffer) = slot.buffer.take() {
                deliver(ManuallyDrop::into_inner(buffer));
            }
            // Only the complete physical fence makes these contexts
            // reusable by a newly initialized boot owner.
            slot.cookie = None;
            slot.marked = false;
        }
        Ok(ManuallyDrop::into_inner(owner.source).into_io())
    }
}

fn dma_extent(address: u64, bytes: u64) -> bool {
    address
        .checked_add(bytes)
        .is_some_and(|end| end <= DMA_LIMIT)
}
