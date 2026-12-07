// SPDX-License-Identifier: GPL-2.0-only
//! Direct-buffer ring (DBR) ownership and observation codecs.
//!
//! Spectral and CFR share the existing SRNG cursor, DMA region and cookie pool, not RX
//! packet conversion tables. Wire codecs do not authorize firmware commands.

use core::num::{NonZeroU16, NonZeroU64};

use crate::{
    cookie_pool::{self, Identity, Layout, Pool, Storage},
    platform_lifecycle::Quiesced,
    rx_wire::{self, BufferAddress, REFILL_BYTES},
    srng::{self, Geometry, Slot, Source, SourceIo},
    srng_hw::DmaRegion,
    transport::Radio,
    wmi::{self, Message, Tag, Tlv, Tlvs},
};

/// Firmware DBR module, also part of the cookie namespace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Module {
    /// Spectral observation.
    Spectral,
    /// Channel frequency response.
    Cfr,
}

impl Module {
    /// Numeric firmware module identifier.
    #[must_use]
    pub const fn wire(self) -> u32 {
        match self {
            Self::Spectral => 0,
            Self::Cfr => 1,
        }
    }

    /// # Errors
    /// Rejects unqualified module identifiers.
    pub const fn parse(raw: u32) -> Result<Self, Error> {
        match raw {
            0 => Ok(Self::Spectral),
            1 => Ok(Self::Cfr),
            _ => Err(Error::Module),
        }
    }
}

/// A distinct DBR instance within one firmware boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    /// Boot-qualified firmware PDEV, not the software cookie index.
    pub radio: Radio,
    /// Independent module namespace.
    pub module: Module,
    /// Non-repeating host ring incarnation.
    pub generation: NonZeroU64,
    /// Host PDEV index occupying cookie bits 18..19.
    pub software_pdev: u8,
}

/// Validation or ownership failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unknown module.
    Module,
    /// Wrong event, record, duplicate field or invalid cardinality.
    Format,
    /// Invalid DMA ring or buffer geometry.
    Geometry,
    /// Wrong scope or allocation.
    Scope,
    /// Ring unavailable for new buffers.
    Paused,
    /// Buffer mapping does not meet the negotiated size/alignment.
    Mapping,
    /// Returned address or manager does not match the outstanding buffer.
    Address,
    /// Caller-provided output already contains an owner or is too small.
    Output,
    /// Two records identify the same cookie within one release batch.
    Duplicate,
    /// Ownership pool error.
    Pool(cookie_pool::Error),
    /// Underlying SRNG error.
    Ring(srng::Error),
    /// Address descriptor encoding error.
    Wire(rx_wire::Error),
    /// WMI TLV framing error.
    Wmi(wmi::Error),
}

impl From<cookie_pool::Error> for Error {
    fn from(value: cookie_pool::Error) -> Self {
        Self::Pool(value)
    }
}
impl From<srng::Error> for Error {
    fn from(value: srng::Error) -> Self {
        Self::Ring(value)
    }
}
impl From<rx_wire::Error> for Error {
    fn from(value: rx_wire::Error) -> Self {
        Self::Wire(value)
    }
}
impl From<wmi::Error> for Error {
    fn from(value: wmi::Error) -> Self {
        Self::Wmi(value)
    }
}

fn words<const N: usize>(value: &[u8]) -> Result<[u32; N], Error> {
    let (chunks, tail) = value.as_chunks::<4>();
    if !tail.is_empty() {
        return Err(Error::Format);
    }
    let chunks: &[[u8; 4]; N] = chunks.try_into().map_err(|_| Error::Format)?;
    Ok(chunks.map(u32::from_le_bytes))
}

/// Firmware-advertised DMA ring requirements (tag 0x2bf).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Capability {
    /// Firmware physical radio identifier.
    pub pdev: u32,
    /// Module namespace.
    pub module: Module,
    /// Minimum advertised ring element count.
    pub minimum_elements: u32,
    /// Minimum mapped buffer bytes.
    pub minimum_bytes: u32,
    /// Required DMA address alignment in bytes.
    pub alignment: u32,
}

impl Capability {
    /// Decode one DMA ring capability record. This describes geometry, not
    /// proof that capture is enabled on the target.
    ///
    /// # Errors
    /// Rejects a wrong tag, invalid length, module or zero/non-power-of-two
    /// alignment and impossible minimum geometry.
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        if tlv.tag != Tag(0x2bf) {
            return Err(Error::Format);
        }
        let [pdev, module, minimum_elements, minimum_bytes, alignment] = words(tlv.value)?;
        let result = Self {
            pdev,
            module: Module::parse(module)?,
            minimum_elements,
            minimum_bytes,
            alignment,
        };
        result.validate()?;
        Ok(result)
    }

    const fn validate(self) -> Result<(), Error> {
        if self.minimum_elements == 0
            || self.minimum_elements > 1 << 18
            || self.minimum_bytes == 0
            || !self.alignment.is_power_of_two()
        {
            return Err(Error::Geometry);
        }
        Ok(())
    }
}

/// Host-selected, checked DMA resources for a firmware ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Resources {
    /// Physical descriptor storage.
    pub descriptors: DmaRegion,
    /// DMA-visible head pointer word.
    pub head: DmaRegion,
    /// DMA-visible tail pointer word.
    pub tail: DmaRegion,
    /// Physical descriptor count (including unused slot).
    pub elements: u32,
    /// Mapped size for each buffer.
    pub buffer_bytes: u32,
    /// Maximum releases per firmware event.
    pub event_count: u32,
    /// Firmware event timeout in milliseconds.
    pub timeout_ms: u32,
}

/// Qualified ring configuration, shared by the codec and buffer owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Config {
    scope: Scope,
    resources: Resources,
    geometry: Geometry,
    alignment: u32,
}

impl Config {
    /// # Errors
    /// Rejects inconsistent PDEV/module, unusable geometry, overlapping
    /// descriptors/pointers, unaligned extents and invalid event bounds.
    pub fn new(scope: Scope, cap: Capability, resources: Resources) -> Result<Self, Error> {
        cap.validate()?;
        if cap.pdev != scope.radio.firmware_pdev
            || cap.module != scope.module
            || scope.software_pdev > 3
        {
            return Err(Error::Scope);
        }
        let geometry = Geometry::new(resources.elements, 8)?;
        if resources.elements < cap.minimum_elements
            || resources.elements > 1 << 18
            || resources.buffer_bytes < cap.minimum_bytes
            || resources.event_count == 0
            || resources.event_count > geometry.capacity()
            || resources.timeout_ms == 0
            || resources.descriptors.bytes() != geometry.words() * 4
            || !resources.descriptors.address().is_multiple_of(8)
            || resources.head.bytes() != 4
            || resources.tail.bytes() != 4
            || !resources.head.address().is_multiple_of(4)
            || !resources.tail.address().is_multiple_of(4)
            || resources.descriptors.overlaps(resources.head)
            || resources.descriptors.overlaps(resources.tail)
            || resources.head.overlaps(resources.tail)
        {
            return Err(Error::Geometry);
        }
        Ok(Self {
            scope,
            resources,
            geometry,
            alignment: cap.alignment,
        })
    }

    /// Original ring identity.
    #[must_use]
    pub const fn scope(self) -> Scope {
        self.scope
    }

    /// SRNG cursor geometry.
    #[must_use]
    pub const fn geometry(self) -> Geometry {
        self.geometry
    }

    /// Caller storage slots, rounded to the existing pool's page size.
    #[must_use]
    pub const fn storage_slots(self) -> u32 {
        self.geometry.entries().div_ceil(512) * 512
    }

    /// Encode the verified stock WMI 0x4034 command body (including TLV).
    /// The caller still owns transport capability authorization.
    #[must_use]
    pub fn encode(self) -> [u8; 52] {
        let r = self.resources;
        let [base_lo, base_hi] = address_words(r.descriptors);
        let [head_lo, head_hi] = address_words(r.head);
        let [tail_lo, tail_hi] = address_words(r.tail);
        encode_words([
            0x02c0_0030,
            self.scope.radio.firmware_pdev,
            self.scope.module.wire(),
            base_lo,
            base_hi,
            head_lo,
            head_hi,
            tail_lo,
            tail_hi,
            r.elements,
            r.buffer_bytes,
            r.event_count,
            r.timeout_ms,
        ])
    }

    const fn accepts(self, mapping: DmaRegion) -> bool {
        mapping.bytes() == self.resources.buffer_bytes
            && mapping.address().is_multiple_of(self.alignment as u64)
            && !mapping.overlaps(self.resources.descriptors)
            && !mapping.overlaps(self.resources.head)
            && !mapping.overlaps(self.resources.tail)
    }
}

const fn address_words(region: DmaRegion) -> [u32; 2] {
    let bytes = region.address().to_le_bytes();
    [
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    ]
}

fn encode_words<const N: usize, const B: usize>(values: [u32; N]) -> [u8; B] {
    let mut result = [0; B];
    for (dst, src) in result.as_chunks_mut::<4>().0.iter_mut().zip(values) {
        dst.copy_from_slice(&src.to_le_bytes());
    }
    result
}

/// A single unpublished buffer and its original DMA mapping.
#[derive(Debug)]
pub struct Buffer<T> {
    mapping: DmaRegion,
    owner: T,
}

impl<T> Buffer<T> {
    /// Construct a buffer after platform preparation/synchronization for DMA.
    pub const fn new(mapping: DmaRegion, owner: T) -> Self {
        Self { mapping, owner }
    }

    /// Original device mapping.
    #[must_use]
    pub const fn mapping(&self) -> DmaRegion {
        self.mapping
    }

    /// Recover an unpublished or fenced owner.
    #[must_use]
    pub fn into_owner(self) -> T {
        self.owner
    }
}

/// Caller-allocated slot in the shared cookie pool.
pub type OwnerSlot<T> = cookie_pool::Slot<Buffer<T>>;

/// Complete post identity, used to correlate sideband metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Posted {
    /// Exact ring incarnation.
    pub scope: Scope,
    /// Host allocation serial and wire cookie.
    pub identity: Identity,
    /// Original mapped region.
    pub mapping: DmaRegion,
}

/// Why the prefix publication stopped.
#[derive(Debug, Eq, PartialEq)]
pub enum Stop<E> {
    /// Ring or buffer inventory exhausted.
    Pressure,
    /// Validation or ownership failure.
    Failure(Error),
    /// Descriptor writer rejected an unpublished descriptor.
    Write(E),
}

/// Outcome of prefix publication.
#[derive(Debug, Eq, PartialEq)]
pub struct Refill<E> {
    /// Number of successfully published buffers.
    pub posted: u32,
    /// First reason publication stopped, if any.
    pub stop: Option<Stop<E>>,
}

/// Ownership authority for one DBR. The runtime binds its exclusive SRNG
/// cursor and routes all WMI events through this scope.
#[derive(Debug)]
pub struct Owner<T, S> {
    config: Config,
    slots: Pool<Buffer<T>, S>,
    outstanding: u32,
    paused: bool,
    retired: bool,
}

impl<T, S: Storage<Buffer<T>>> Owner<T, S> {
    /// # Errors
    /// Rejects incorrect or already occupied caller storage.
    pub fn new(config: Config, slots: &mut Option<S>) -> Result<Self, Error> {
        let pages = u16::try_from(config.storage_slots() / 512).map_err(|_| Error::Geometry)?;
        let pages = NonZeroU16::new(pages).ok_or(Error::Geometry)?;
        let layout = Layout::new(
            u16::from(config.scope.software_pdev) << 9,
            pages,
            NonZeroU16::MIN,
        )?;
        Ok(Self {
            config,
            slots: Pool::new(config.scope.radio.boot, layout, 0, slots)?,
            outstanding: 0,
            paused: false,
            retired: false,
        })
    }

    /// Stop new submissions without revoking firmware-owned mappings.
    pub const fn pause(&mut self) {
        self.paused = true;
    }

    /// Resume after temporary pressure, not after a fenced drain.
    ///
    /// # Errors
    /// Rejects retired owners.
    pub const fn resume(&mut self) -> Result<(), Error> {
        if self.retired {
            return Err(Error::Paused);
        }
        self.paused = false;
        Ok(())
    }

    /// Number of buffers still owned by firmware.
    #[must_use]
    pub const fn outstanding(&self) -> u32 {
        self.outstanding
    }

    fn post<E>(
        &mut self,
        input: &mut Option<Buffer<T>>,
        write: impl FnOnce(&[u8; REFILL_BYTES]) -> Result<(), E>,
    ) -> Result<Posted, Stop<E>> {
        let buffer = input.take().ok_or(Stop::Failure(Error::Mapping))?;
        let mapping = buffer.mapping;
        if !self.config.accepts(mapping) {
            *input = Some(buffer);
            return Err(Stop::Failure(Error::Mapping));
        }
        let reservation = match self.slots.reserve(buffer) {
            Ok(reservation) => reservation,
            Err(error) => {
                *input = Some(error.owner);
                return Err(Stop::Failure(error.reason.into()));
            }
        };
        let identity = reservation.identity();
        let result = BufferAddress {
            address: mapping.address(),
            cookie: identity.cookie,
            manager: 0,
        }
        .encode()
        .map_err(|error| Stop::Failure(error.into()))
        .and_then(|bytes| write(&bytes).map_err(Stop::Write));
        if let Err(error) = result {
            *input = Some(
                self.slots
                    .retract(identity)
                    .map_err(|e| Stop::Failure(e.into()))?,
            );
            return Err(error);
        }
        if let Err(error) = self.slots.publish(reservation) {
            *input = Some(
                self.slots
                    .retract(identity)
                    .map_err(|e| Stop::Failure(e.into()))?,
            );
            return Err(Stop::Failure(error.reason.into()));
        }
        self.outstanding += 1;
        Ok(Posted {
            scope: self.config.scope,
            identity,
            mapping,
        })
    }

    /// Publish independent prepared buffers in one ordered doorbell. The
    /// receipt callback records the exact allocation identities before
    /// hardware visibility. Reclaimed descriptor slots are not buffer
    /// completions. A write failure retains the unposted owner.
    ///
    /// # Errors
    /// Rejects wrong scope/geometry, paused/retired state, busy cursor,
    /// invalid hardware pointer or exhausted allocation serial.
    pub fn refill<B: SourceIo, E>(
        &mut self,
        scope: Scope,
        ring: &mut Source<B>,
        inputs: &mut [Option<Buffer<T>>],
        mut write: impl FnMut(&mut B, Slot, &[u8; REFILL_BYTES]) -> Result<(), E>,
        mut receipt: impl FnMut(Posted),
    ) -> Result<Refill<E>, Error> {
        if scope != self.config.scope {
            return Err(Error::Scope);
        }
        if self.paused || self.retired {
            return Err(Error::Paused);
        }
        if ring.geometry() != self.config.geometry || ring.staged() != 0 {
            return Err(Error::Geometry);
        }
        ring.refresh()?;
        ring.reclaim_consumed();
        let requested = u32::try_from(inputs.len()).unwrap_or(u32::MAX);
        let count = requested
            .min(ring.free())
            .min(self.config.geometry.capacity() - self.outstanding);
        self.slots.preflight(count)?;
        let mut stop = (count < requested).then_some(Stop::Pressure);
        for input in inputs.iter_mut().take(count as usize) {
            match ring.stage(|io, slot| {
                self.post(input, |bytes| write(io, slot, bytes))
                    .map(&mut receipt)
            }) {
                Ok(true) => {}
                Ok(false) => {
                    stop = Some(Stop::Pressure);
                    break;
                }
                Err(error) => {
                    stop = Some(error);
                    break;
                }
            }
        }
        Ok(Refill {
            posted: ring.publish(),
            stop,
        })
    }

    /// Claim one firmware-released buffer. The firmware wire cookie has no
    /// serial: identical cookie/address reuse must be separated by the
    /// terminal-event contract and producer fence, not guessed from a
    /// host-generated sequence.
    ///
    /// # Errors
    /// Rejects wrong scope, manager, address or missing published owner.
    pub fn claim(&mut self, scope: Scope, entry: ReleaseEntry) -> Result<Reaped<T>, Error> {
        if scope != self.config.scope {
            return Err(Error::Scope);
        }
        if entry.address.manager != 0 {
            return Err(Error::Address);
        }
        let (identity, buffer) =
            self.slots
                .claim_published(scope.radio.boot, entry.address.cookie, |buffer| {
                    buffer.mapping.address() == entry.address.address
                })?;
        self.outstanding -= 1;
        Ok(Reaped {
            posted: Posted {
                scope,
                identity,
                mapping: buffer.mapping,
            },
            buffer,
        })
    }

    /// Retire the entire old inventory only after a producer fence.
    ///
    /// # Errors
    /// Rejects a fence from another boot without changing ownership.
    pub fn drain(&mut self, proof: &Quiesced, retire: impl FnMut(Buffer<T>)) -> Result<(), Error> {
        self.slots.drain_all(proof, retire)?;
        self.retired = true;
        self.paused = true;
        self.outstanding = 0;
        Ok(())
    }
}

/// Terminal ownership, not yet synchronized for CPU access.
#[derive(Debug)]
pub struct Reaped<T> {
    posted: Posted,
    buffer: Buffer<T>,
}

/// Failure to synchronize a terminal buffer, retaining the original owner.
#[derive(Debug)]
pub struct SyncError<T, E> {
    /// Adapter failure.
    pub reason: E,
    /// Original terminal buffer.
    pub buffer: Reaped<T>,
}

impl<T> Reaped<T> {
    /// Exact original publication.
    #[must_use]
    pub const fn posted(&self) -> Posted {
        self.posted
    }

    /// Transfer to CPU ownership only after synchronizing the original
    /// mapping. The adapter may unmap instead of sync, according to its
    /// allocation contract.
    ///
    /// # Errors
    /// Returns the original terminal owner on platform failure.
    pub fn sync<E>(
        mut self,
        sync: impl FnOnce(&mut T, DmaRegion) -> Result<(), E>,
    ) -> Result<CpuBuffer<T>, SyncError<T, E>> {
        if let Err(reason) = sync(&mut self.buffer.owner, self.buffer.mapping) {
            return Err(SyncError {
                reason,
                buffer: self,
            });
        }
        Ok(CpuBuffer {
            posted: self.posted,
            owner: self.buffer.owner,
        })
    }
}

/// A synchronized CPU-owned buffer; no capture payload is copied.
#[derive(Debug)]
pub struct CpuBuffer<T> {
    posted: Posted,
    owner: T,
}

impl<T> CpuBuffer<T> {
    /// Original allocation identity and mapped extent.
    #[must_use]
    pub const fn posted(&self) -> Posted {
        self.posted
    }

    /// Borrow the synchronized original allocation.
    #[must_use]
    pub const fn owner(&self) -> &T {
        &self.owner
    }

    /// Transfer the synchronized owner for recycle or consumption.
    #[must_use]
    pub fn into_owner(self) -> T {
        self.owner
    }
}

/// A WMI DBR release record (tag 0x2c3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReleaseEntry {
    address: BufferAddress,
}

impl ReleaseEntry {
    /// # Errors
    /// Rejects a wrong tag or length.
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        if tlv.tag != Tag(0x2c3) {
            return Err(Error::Format);
        }
        let [lo, hi] = words(tlv.value)?;
        Ok(Self {
            address: BufferAddress::decode(lo, hi),
        })
    }

    /// Full returned address, cookie and return-manager fields.
    #[must_use]
    pub const fn address(self) -> BufferAddress {
        self.address
    }
}

/// Spectral metadata from the verified stock release descriptor (tag 0x2e7).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpectralMetadata {
    /// Per-chain raw signed noise-floor values.
    pub noise_floor: [i32; 8],
    /// Firmware reset delay.
    pub reset_delay: u32,
    /// First center frequency.
    pub frequency1: u32,
    /// Second center frequency.
    pub frequency2: u32,
    /// Firmware channel-width encoding.
    pub width: u32,
}

impl SpectralMetadata {
    /// # Errors
    /// Rejects malformed or wrong-tag metadata.
    pub fn parse(tlv: Tlv<'_>) -> Result<Self, Error> {
        if tlv.tag != Tag(0x2e7) {
            return Err(Error::Format);
        }
        let [
            first,
            second,
            third,
            fourth,
            fifth,
            sixth,
            seventh,
            eighth,
            reset_delay,
            frequency1,
            frequency2,
            width,
        ] = words(tlv.value)?;
        Ok(Self {
            noise_floor: [first, second, third, fourth, fifth, sixth, seventh, eighth]
                .map(|x| i32::from_le_bytes(x.to_le_bytes())),
            reset_delay,
            frequency1,
            frequency2,
            width,
        })
    }
}

/// A structurally complete release batch. Module-specific sideband metadata
/// stays borrowed; unknown CFR extensions are not interpreted as spectral.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseBatch<'a> {
    scope: Scope,
    entries: Tlvs<'a>,
    metadata: Tlvs<'a>,
    count: u32,
}

impl<'a> ReleaseBatch<'a> {
    /// Check all framing, counts, scope and records before exposing the batch.
    /// The origin is captured at ingress, not reconstructed from the active ring.
    /// CFR record layout is explicitly qualified by the adapter.
    ///
    /// # Errors
    /// Rejects incomplete, ambiguous or mismatched release records.
    pub fn parse(
        message: Message<'a>,
        origin: Scope,
        config: Config,
        format: MetadataFormat,
    ) -> Result<Self, Error> {
        if origin != config.scope {
            return Err(Error::Scope);
        }
        if message.header.id.get() != 0x401c {
            return Err(Error::Format);
        }
        let mut fixed = None;
        let mut entries = None;
        let mut metadata = None;
        for tlv in message.tlvs.iter() {
            match tlv.tag.0 {
                0x2c2 if fixed.is_none() => fixed = Some(words::<4>(tlv.value)?),
                18 if entries.is_none() => entries = Some(tlv.nested()?),
                18 if metadata.is_none() => metadata = Some(tlv.nested()?),
                _ => return Err(Error::Format),
            }
        }
        let [pdev, module, count, metadata_count] = fixed.ok_or(Error::Format)?;
        if pdev != config.scope.radio.firmware_pdev || Module::parse(module)? != config.scope.module
        {
            return Err(Error::Scope);
        }
        let entries = entries.ok_or(Error::Format)?;
        let metadata = metadata.ok_or(Error::Format)?;
        if count == 0
            || count > config.resources.event_count
            || count != metadata_count
            || entries.iter().count() != count as usize
            || metadata.iter().count() != count as usize
        {
            return Err(Error::Format);
        }
        for tlv in entries.iter() {
            let entry = ReleaseEntry::parse(tlv)?;
            if entry.address.manager != 0
                || entry.address.cookie.raw() >> 18 != u32::from(config.scope.software_pdev)
            {
                return Err(Error::Address);
            }
        }
        for tlv in metadata.iter() {
            match (origin.module, format) {
                (Module::Spectral, MetadataFormat::Spectral) => {
                    SpectralMetadata::parse(tlv)?;
                }
                (Module::Cfr, MetadataFormat::Cfr { tag, bytes })
                    if tag == tlv.tag && bytes != 0 && usize::from(bytes) == tlv.value.len() => {}
                _ => return Err(Error::Format),
            }
        }
        Ok(Self {
            scope: config.scope,
            entries,
            metadata,
            count,
        })
    }

    /// Qualified scope for this terminal event.
    #[must_use]
    pub const fn scope(self) -> Scope {
        self.scope
    }

    /// Number of release/metadata pairs.
    #[must_use]
    pub const fn count(self) -> u32 {
        self.count
    }

    /// Iterate validated records in firmware release order.
    pub fn pairs(self) -> impl Iterator<Item = (Tlv<'a>, Tlv<'a>)> {
        self.entries.iter().zip(self.metadata.iter())
    }
}

/// Metadata format chosen from the acknowledged firmware schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MetadataFormat {
    /// Verified stock spectral metadata.
    Spectral,
    /// Explicitly qualified CFR record format, retained as raw bytes.
    Cfr {
        /// Exact record tag.
        tag: Tag,
        /// Exact record body length.
        bytes: u16,
    },
}

/// Terminal buffer and its original, borrowed metadata.
#[derive(Debug)]
pub struct Released<'a, T> {
    /// Buffer requiring CPU DMA synchronization.
    pub buffer: Reaped<T>,
    /// Metadata from the matching position in the release batch.
    pub metadata: Tlv<'a>,
}

impl<T, S: Storage<Buffer<T>>> Owner<T, S> {
    /// Number of scratch bitmap words required for atomic release preflight.
    #[must_use]
    pub const fn scratch_words(&self) -> u32 {
        self.config.storage_slots() / 64
    }

    /// Check every owner, address and duplicate cookie before transferring
    /// any buffer from a release batch. The caller supplies scratch bits and
    /// vacant output slots, so even large batches require no allocation.
    ///
    /// # Errors
    /// Rejects wrong scope, occupied or insufficient output, short scratch,
    /// duplicate cookie or unavailable/mismatched owner without releasing
    /// any buffer.
    pub fn claim_batch<'a>(
        &mut self,
        batch: ReleaseBatch<'a>,
        scratch: &mut [u64],
        output: &mut [Option<Released<'a, T>>],
    ) -> Result<usize, Error> {
        if batch.scope != self.config.scope {
            return Err(Error::Scope);
        }
        let count = batch.count as usize;
        let output = output.get_mut(..count).ok_or(Error::Output)?;
        if output.iter().any(Option::is_some) {
            return Err(Error::Output);
        }
        let scratch = scratch
            .get_mut(..self.scratch_words() as usize)
            .ok_or(Error::Output)?;
        scratch.fill(0);
        for (entry, _) in batch.pairs() {
            let entry = ReleaseEntry::parse(entry)?;
            let index = self.slots.check_published(
                batch.scope.radio.boot,
                entry.address.cookie,
                |buffer| buffer.mapping.address() == entry.address.address,
            )?;
            let mask = 1u64 << (index % 64);
            let word = scratch.get_mut(index / 64).ok_or(Error::Output)?;
            if *word & mask != 0 {
                return Err(Error::Duplicate);
            }
            *word |= mask;
        }
        for ((entry, metadata), slot) in batch.pairs().zip(output) {
            *slot = Some(Released {
                buffer: self.claim(batch.scope, ReleaseEntry::parse(entry)?)?,
                metadata,
            });
        }
        Ok(count)
    }
}

/// Stock spectral trigger operation. Zero preserves existing trigger state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Trigger {
    /// Leave trigger unchanged.
    Keep,
    /// Start capture.
    Set,
    /// Stop capture.
    Clear,
}

/// Stock spectral enable operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Enable {
    /// Leave enable unchanged.
    Keep,
    /// Enable spectral mode.
    Set,
    /// Disable spectral mode.
    Clear,
}

/// Encode stock WMI 0x15002 (20-byte TLV), including the mode word
/// absent in the older upstream reference. No service is enabled here.
#[must_use]
pub fn spectral_enable(vdev: u8, trigger: Trigger, enable: Enable, mode: u8) -> [u8; 20] {
    encode_words([
        0x008e_0010,
        u32::from(vdev),
        trigger as u32,
        enable as u32,
        u32::from(mode),
    ])
}

/// Stock spectral configuration words in recovered wire order.
///
/// Width selection and unresolved field semantics remain the responsibility
/// of the qualified capability adapter, not an upstream compatibility mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpectralConfig {
    /// VDEV identifier.
    pub vdev: u8,
    /// Twenty zero-extended host halfwords at wire offsets 0x08..0x54.
    pub fields: [u16; 20],
    /// Already converted target bandwidth selector, not Linux width.
    pub bandwidth: u32,
    /// Original host halfword at offset 44, sent at wire offset 0x60.
    pub field_60: u16,
    /// Original host halfword at offset 6, sent at wire offset 0x64.
    pub field_64: u16,
}

impl SpectralConfig {
    /// Encode stock WMI 0x15001 with the recovered 100-byte payload.
    /// The word at offset 0x58 is zero as in the stock host path.
    #[must_use]
    pub fn encode(self) -> [u8; 104] {
        let mut bytes = [0; 104];
        for (dst, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(
            [0x008d_0064, u32::from(self.vdev)].into_iter().chain(self.fields.map(u32::from))
                .chain([0, self.bandwidth, u32::from(self.field_60), u32::from(self.field_64)])
        ) {
            *dst = word.to_le_bytes();
        }
        bytes
    }
}

/// Stock peer CFR capture request, preserving the four firmware parameters
/// in their exact order; no unverified capture policy is synthesized.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCapture {
    /// VDEV identifier.
    pub vdev: u32,
    /// Peer MAC address.
    pub peer: [u8; 6],
    /// Four target-qualified capture parameter words.
    pub parameters: [u32; 4],
}

impl PeerCapture {
    /// Encode WMI 0x601a with the stock 28-byte body.
    #[must_use]
    pub fn encode(self) -> [u8; 32] {
        let [first, second, third, fourth, fifth, sixth] = self.peer;
        let [param0, param1, param2, param3] = self.parameters;
        encode_words([
            0x02f3_001c,
            self.vdev,
            u32::from_le_bytes([first, second, third, fourth]),
            u32::from(u16::from_le_bytes([fifth, sixth])),
            param0,
            param1,
            param2,
            param3,
        ])
    }
}
