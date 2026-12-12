// SPDX-License-Identifier: BSD-3-Clause-Clear
// Copyright (c) 2018-2021 The Linux Foundation. All rights reserved.
// Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
// Register programming: backports-7.2 ath12k/wifi7/hal.c and hal.h.
//! Shared Wi-Fi 7 UMAC source/destination ring initialization.

use crate::srng::Geometry;

pub mod restore;
pub mod stop;

const ADDRESS_LIMIT: u64 = 1 << 40;

/// WBM idle link list is a source ring without DMA tail writeback.
pub const WBM_IDLE_RING_ID: u8 = 120;

/// DMA extent, register geometry or hardware field validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Address or extent cannot be represented in the hardware DMA domain.
    Address,
    /// Requested subregion does not fit the original allocation.
    Extent,
    /// Independently owned DMA extents overlap.
    Overlap,
    /// Register offset or register block geometry is invalid.
    Register,
    /// Ring or interrupt parameter cannot be represented by the hardware field.
    Field,
}

/// Validated contiguous device-visible DMA extent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DmaRegion {
    address: u64,
    bytes: u32,
}

impl DmaRegion {
    /// # Errors
    /// Requires a positive extent inside the hardware's 40-bit domain.
    pub const fn new(address: u64, bytes: u32) -> Result<Self, Error> {
        if bytes == 0 || address > ADDRESS_LIMIT - bytes as u64 {
            return Err(Error::Address);
        }
        Ok(Self { address, bytes })
    }

    /// Start of the validated DMA extent.
    #[must_use = "use the validated DMA address"]
    pub const fn address(self) -> u64 {
        self.address
    }

    /// Length of the validated DMA extent in bytes.
    #[must_use = "bound coherent accesses to the validated extent"]
    pub const fn bytes(self) -> u32 {
        self.bytes
    }

    /// # Errors
    /// Rejects any slice outside the original extent.
    pub const fn slice(self, offset: u32, bytes: u32) -> Result<Self, Error> {
        if offset > self.bytes || bytes > self.bytes - offset {
            return Err(Error::Extent);
        }
        Self::new(self.address + offset as u64, bytes)
    }

    /// Locate a DMA subregion as a range of native 32-bit allocation words.
    ///
    /// # Errors
    /// Requires aligned whole words within the original allocation.
    pub fn word_range(self, region: Self) -> Result<core::ops::Range<usize>, Error> {
        if !self.address.is_multiple_of(4)
            || !region.address.is_multiple_of(4)
            || !region.bytes.is_multiple_of(4)
        {
            return Err(Error::Address);
        }
        let offset = region
            .address
            .checked_sub(self.address)
            .ok_or(Error::Extent)?;
        let offset = u32::try_from(offset).map_err(|_| Error::Extent)?;
        if offset > self.bytes || region.bytes > self.bytes - offset {
            return Err(Error::Extent);
        }
        let start = usize::try_from(offset / 4).map_err(|_| Error::Extent)?;
        let end = usize::try_from((offset + region.bytes) / 4).map_err(|_| Error::Extent)?;
        Ok(start..end)
    }

    /// Whether two validated DMA extents share any bytes.
    #[must_use = "distinct rings and pointer words must not alias"]
    pub const fn overlaps(self, other: Self) -> bool {
        self.address < other.address + other.bytes as u64
            && other.address < self.address + self.bytes as u64
    }

    const fn words(self) -> (u32, u32) {
        let [lo0, lo1, lo2, lo3, hi, ..] = self.address.to_le_bytes();
        (u32::from_le_bytes([lo0, lo1, lo2, lo3]), hi as u32)
    }
}

/// IPQ5332 CE registers are relative to the dedicated remapped resource;
/// QCN6432 registers use device offsets resolved by the windowed BAR adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Space {
    /// Normal device register address space.
    Device,
    /// Separate IPQ5332 copy-engine resource address space.
    CopyEngine,
}

/// Logical register reference before platform MMIO routing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Register {
    /// Register address space.
    pub space: Space,
    /// Byte offset within the selected register space.
    pub offset: u32,
}

/// Host direction of an initialized hardware ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// Host produces source descriptors.
    Source,
    /// Host consumes destination descriptors.
    Destination,
}

const BASE_MSB: u32 = 4;
const MISC: u32 = 0x10;
const ENABLE: u32 = 1 << 6;

/// A sequential readback of one powered SRNG's geometry and pointers.
/// Equal cursor words or a cleared enable request alone do not prove
/// that the hardware has drained its internal or interconnect queues.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Readback {
    /// Raw base-address MSB and ring-size fields.
    pub base_msb: u32,
    /// Raw ring MISC control and status.
    pub misc: u32,
    /// Current head pointer word.
    pub head: u32,
    /// Current tail pointer word.
    pub tail: u32,
}

impl Readback {
    /// Observed SRNG enable request.
    #[must_use = "observe the hardware enable request, not completion"]
    pub const fn enabled(self) -> bool {
        self.misc & ENABLE != 0
    }

    /// The two sampled pointer words are equal.
    #[must_use = "cursor equality alone is not a hardware retirement fence"]
    pub const fn cursors_equal(self) -> bool {
        self.head == self.tail
    }
}

/// A powered register read could not establish the requested word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadError<E> {
    /// Platform MMIO access failed.
    Access(E),
    /// An all-ones value cannot qualify the hardware state.
    Unavailable(Register),
}

/// Register offsets shared by IPQ5332 and QCN6432's Wi-Fi 7 UMAC HAL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Registers {
    space: Space,
    base: u32,
    head: u32,
}

impl Registers {
    /// # Errors
    /// Rejects unaligned or overflowing register blocks.
    pub const fn new(space: Space, base: u32, head: u32) -> Result<Self, Error> {
        if !base.is_multiple_of(4)
            || !head.is_multiple_of(4)
            || base > u32::MAX - 0x50
            || head > u32::MAX - 4
        {
            return Err(Error::Register);
        }
        Ok(Self { space, base, head })
    }

    const fn register(self, offset: u32) -> Register {
        Register {
            space: self.space,
            offset: self.base + offset,
        }
    }

    /// Read the original powered ring registers, with no writes.
    /// The caller serializes access with reset and power transitions.
    ///
    /// # Errors
    /// A failed or unavailable register invalidates the observation.
    pub fn readback<E>(
        self,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Readback, ReadError<E>> {
        let mut word = |register| {
            let value = read(register).map_err(ReadError::Access)?;
            if value == u32::MAX {
                return Err(ReadError::Unavailable(register));
            }
            Ok(value)
        };
        Ok(Readback {
            base_msb: word(self.register(BASE_MSB))?,
            misc: word(self.register(MISC))?,
            head: word(self.doorbell(Direction::Source))?,
            tail: word(self.doorbell(Direction::Destination))?,
        })
    }

    /// Original SRNG MISC register containing its enable request.
    #[must_use = "address the original SRNG control register"]
    pub const fn control(self) -> Register {
        self.register(0x10)
    }

    /// Read the original powered ring registers, with no writes.
    /// The caller serializes access with reset and power transitions.
    ///
    /// # Errors
    /// A failed or unavailable register invalidates the observation.
    pub fn readback<E>(
        self,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Readback, ReadError<E>> {
        let mut word = |register| {
            let value = read(register).map_err(ReadError::Access)?;
            if value == u32::MAX {
                return Err(ReadError::Unavailable(register));
            }
            Ok(value)
        };
        Ok(Readback {
            base_msb: word(self.register(BASE_MSB))?,
            misc: word(self.register(MISC))?,
            head: word(self.doorbell(Direction::Source))?,
            tail: word(self.doorbell(Direction::Destination))?,
        })
    }

    /// Register to which the host publishes its head or tail pointer.
    #[must_use = "source owners publish to the head; destination owners to the tail"]
    pub const fn doorbell(self, direction: Direction) -> Register {
        Register {
            space: self.space,
            offset: self.head
                + match direction {
                    Direction::Source => 0,
                    Direction::Destination => 4,
                },
        }
    }
}

/// Actual hardware message-signaled interrupt transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Msi {
    /// Device-visible MSI doorbell address.
    pub address: u64,
    /// MSI data value assigned by the original interrupt domain.
    pub data: u32,
}

/// Interrupt coalescing and delivery parameters for an SRNG.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Interrupt {
    /// Actual MSI message for hybrid delivery; direct IRQ uses none.
    pub msi: Option<Msi>,
    /// Number of descriptors triggering batch interrupt.
    pub batch_entries: u32,
    /// Interrupt timer threshold in microseconds.
    pub timer_us: u32,
    /// Source ring low-entry threshold.
    pub low_entries: u32,
}

/// Complete validated-input description of one physical ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Parameters {
    /// Physical register block and doorbell offsets.
    pub registers: Registers,
    /// Host producer or consumer direction.
    pub direction: Direction,
    /// Hardware ring identifier.
    pub ring_id: u8,
    /// Descriptor count and word stride.
    pub geometry: Geometry,
    /// Coherent descriptor DMA extent.
    pub ring: DmaRegion,
    /// Coherent remote pointer writeback word.
    pub remote: DmaRegion,
    /// Interrupt message and moderation parameters.
    pub interrupt: Interrupt,
}

/// The platform owns MMIO mappings and coherent DMA regions.
///
/// Register access must use the appropriate bus/window lock and ordered
/// writes. A failed operation may have partially modified hardware; callers
/// must retain every mapping until actual quiescence. Never issue an initialized
/// ring witness for a failed operation.
pub trait Io {
    /// Original platform register or DMA operation failure type.
    type Error;

    /// # Errors
    /// Invalid or unavailable register mapping, or uncertain publication.
    fn write32(&mut self, register: Register, value: u32) -> Result<(), Self::Error>;
    /// # Errors
    /// Invalid or unavailable register mapping.
    fn read32(&mut self, register: Register) -> Result<u32, Self::Error>;
    /// # Errors
    /// The exact DMA extent is not mapped or cannot be initialized.
    fn zero_dma(&mut self, region: DmaRegion) -> Result<(), Self::Error>;
    /// # Errors
    /// The adapter cannot establish ordered DMA publication.
    fn publish_dma(&mut self) -> Result<(), Self::Error>;
}

/// A platform that can seed an original coherent pointer writeback word
/// with a nonzero offset. The externally prepared descriptor backing is
/// never accessed by the CPU through this interface.
pub trait ExternalIo: Io {
    /// Write one initial hardware pointer in little-endian word units.
    /// # Errors
    /// The exact coherent writeback word is not owned by this adapter.
    fn seed_remote(&mut self, region: DmaRegion, offset_words: u32) -> Result<(), Self::Error>;
}

/// A prepared external descriptor ring with an agreed empty cursor.
///
/// The original platform owns the descriptor allocation and has already
/// initialized it before publishing its streaming mappings to either DMA
/// engine. The caller must establish quiescence and prevent both peers
/// from producing until the complete initial configuration is installed.
#[derive(Clone, Copy, Debug)]
pub struct ExternalPlan {
    plan: Plan,
    initial: u32,
}

impl ExternalPlan {
    /// # Errors
    /// The external initial offset is unaligned, outside the validated
    /// ring or the ring has no remote pointer writeback.
    pub const fn new(plan: Plan, initial: u32) -> Result<Self, Error> {
        let geometry = plan.parameters.geometry;
        if plan.parameters.ring_id == WBM_IDLE_RING_ID
            || initial >= geometry.words()
            || !initial.is_multiple_of(geometry.stride_words())
        {
            return Err(Error::Field);
        }
        Ok(Self { plan, initial })
    }

    /// Initialize without CPU reads, writes or synchronization of the
    /// already externally prepared descriptor allocation. Initialize both
    /// doorbells and the coherent writeback word to the same agreed index.
    /// # Errors
    /// A failed hardware operation may have partially exposed the ring.
    /// The original backing and pointer owner must remain retained.
    pub fn initialize<I: ExternalIo>(self, io: &mut I) -> Result<(), I::Error> {
        self.plan.program(io, self.initial, true, |io, region| {
            io.seed_remote(region, self.initial)
        })
    }

    /// Exact SRNG geometry and original pointer/DMA extent.
    #[must_use = "validate the original geometry and DMA extent"]
    pub const fn parameters(&self) -> Parameters {
        self.plan.parameters()
    }
}

/// Fully validated initialization of a fresh UMAC ring.
#[derive(Clone, Copy, Debug)]
pub struct Plan {
    parameters: Parameters,
    ring: DmaRegion,
    remote: DmaRegion,
    interrupt_word: u32,
    low_words: u32,
    msi_region: Option<DmaRegion>,
}

impl Plan {
    /// Validate every field before the first hardware access.
    ///
    /// # Errors
    /// Rejects unrepresentable fields, invalid DMA extents and aliasing.
    pub fn new(parameters: Parameters) -> Result<Self, Error> {
        if parameters.ring_id == WBM_IDLE_RING_ID && parameters.direction != Direction::Source {
            return Err(Error::Field);
        }
        let geometry = parameters.geometry;
        let ring = parameters
            .ring
            .slice(0, geometry.words().checked_mul(4).ok_or(Error::Field)?)?;
        let remote = parameters.remote.slice(0, 4)?;
        if !ring.address().is_multiple_of(8) || !remote.address().is_multiple_of(4) {
            return Err(Error::Address);
        }
        if ring.overlaps(remote) {
            return Err(Error::Overlap);
        }
        if geometry.words() > 0x000f_ffff || geometry.stride_words() > 0xff {
            return Err(Error::Field);
        }
        let interrupt = parameters.interrupt;
        let timer = match parameters.direction {
            Direction::Source => interrupt.timer_us,
            Direction::Destination => interrupt.timer_us >> 3,
        };
        let batch = interrupt
            .batch_entries
            .checked_mul(geometry.stride_words())
            .ok_or(Error::Field)?;
        let low_words = interrupt
            .low_entries
            .checked_mul(geometry.stride_words())
            .ok_or(Error::Field)?;
        if timer > 0xffff
            || batch > 0x7fff
            || low_words > 0xffff
            || interrupt.low_entries > geometry.capacity()
            || (parameters.direction == Direction::Destination && low_words != 0)
        {
            return Err(Error::Field);
        }
        let msi_region = interrupt
            .msi
            .map(|msi| {
                if !msi.address.is_multiple_of(4) {
                    return Err(Error::Address);
                }
                DmaRegion::new(msi.address, 4)
            })
            .transpose()?;
        Ok(Self {
            parameters,
            ring,
            remote,
            interrupt_word: (timer << 16) | batch,
            low_words,
            msi_region,
        })
    }

    /// Exact validated parameters retained by the initialization plan.
    #[must_use = "retain exact coherent allocation and pointer geometry"]
    pub const fn parameters(&self) -> Parameters {
        self.parameters
    }

    /// Program the fresh ring in the original HAL order, with DMA
    /// publication before the enable register. The caller must establish
    /// actual device quiescence before programming or reprogramming.
    ///
    /// # Errors
    /// Stops at the first adapter error. Hardware may be partly initialized;
    /// recovery must fence the device before releasing any allocation.
    pub fn initialize<I: Io>(self, io: &mut I) -> Result<(), I::Error> {
        io.zero_dma(self.ring)?;
        self.program(io, 0, false, Io::zero_dma)
    }

    /// Initialize a fresh ring with explicit MSI configuration, clearing
    /// any stale MSI enable when the plan has no configured MSI.
    /// # Errors
    /// As for initialize. The plan's interrupt configuration is retained;
    /// absent MSI explicitly clears the old enable.
    pub fn initialize_explicit_msi<I: Io>(self, io: &mut I) -> Result<(), I::Error> {
        io.zero_dma(self.ring)?;
        self.program(io, 0, true, Io::zero_dma)
    }

    fn program<I: Io>(
        self,
        io: &mut I,
        initial: u32,
        clear_unconfigured_msi: bool,
        seed: impl FnOnce(&mut I, DmaRegion) -> Result<(), I::Error>,
    ) -> Result<(), I::Error> {
        let Parameters {
            registers,
            direction,
            ring_id,
            geometry,
            interrupt,
            ..
        } = self.parameters;
        if let (Some(msi), Some(region)) = (interrupt.msi, self.msi_region) {
            let (low, high) = region.words();
            io.write32(registers.register(0x48), low)?;
            io.write32(registers.register(0x4c), high | 0x100)?;
            io.write32(registers.register(0x50), msi.data)?;
        } else if clear_unconfigured_msi {
            io.write32(registers.register(0x4c), 0)?;
        }
        let (low, high) = self.ring.words();
        io.write32(registers.register(0), low)?;
        io.write32(registers.register(BASE_MSB), high | (geometry.words() << 8))?;
        let id = match direction {
            Direction::Source => 0,
            Direction::Destination => u32::from(ring_id) << 8,
        };
        io.write32(registers.register(8), id | geometry.stride_words())?;
        let (remote_offset, irq_offset, misc) = match direction {
            Direction::Source => (0x1c, 0x30, 0x42),
            Direction::Destination => (0x14, 0x24, 0x40),
        };
        io.write32(registers.register(irq_offset), self.interrupt_word)?;
        if direction == Direction::Source {
            io.write32(registers.register(0x34), self.low_words)?;
        }
        let idle = ring_id == WBM_IDLE_RING_ID;
        if !idle {
            let (low, high) = self.remote.words();
            io.write32(registers.register(remote_offset), low)?;
            io.write32(registers.register(remote_offset + 4), high)?;
        }
        io.write32(registers.doorbell(Direction::Source), initial)?;
        io.write32(registers.doorbell(Direction::Destination), initial)?;
        seed(io, self.remote)?;
        io.publish_dma()?;
        io.write32(registers.register(MISC), misc | u32::from(idle))
    }
}
