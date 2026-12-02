// SPDX-License-Identifier: GPL-2.0-only
//! Kernel DMA allocation and fixed-window MMIO for CE initialization.
//!
//! The platform keeps these resources within one device boot, serializes
//! setup against reset and selector changes, and retains armed allocations
//! even when the first register write fails. The kernel's DMA word access
//! macros avoid forming CPU slices over device-accessible memory.

use core::mem::ManuallyDrop;
use kernel::{
    device::{Bound, Device},
    dma::CoherentAllocation,
    io::Io,
    prelude::*,
};
use wireless_ath12k::{
    ce_hw::{self, DeviceSetup, Initialized, PIPE_COUNT},
    mmio::{self, FixedWindows},
    platform_lifecycle::Quiesced,
    srng_hw::{self, DmaRegion, Register, Space},
    transport::BootIdentity,
};

unsafe extern "C" {
    fn wireless_redox_dma_wmb();
}

/// DMA storage which has not yet been advertised to hardware.
pub struct Prepared {
    boot: BootIdentity,
    region: DmaRegion,
    allocation: CoherentAllocation<u32>,
}

impl Prepared {
    pub fn allocate(device: &Device<Bound>, boot: BootIdentity, bytes: u32) -> Result<Self> {
        if bytes == 0 || !bytes.is_multiple_of(4) {
            return Err(EINVAL);
        }
        let words = usize::try_from(bytes / 4).map_err(|_| EOVERFLOW)?;
        let allocation = CoherentAllocation::<u32>::alloc_coherent(device, words, GFP_KERNEL)?;
        let region = DmaRegion::new(allocation.dma_handle() as u64, bytes).map_err(|_| EINVAL)?;
        if !region.address().is_multiple_of(8) {
            return Err(EINVAL);
        }
        Ok(Self {
            boot,
            region,
            allocation,
        })
    }

    /// Arm only after all resource allocation/preflight has succeeded.
    /// The allocation can no longer be implicitly freed on a setup error.
    pub fn arm(self) -> Armed {
        Armed {
            boot: self.boot,
            region: self.region,
            allocation: ManuallyDrop::new(self.allocation),
        }
    }

    pub const fn region(&self) -> DmaRegion {
        self.region
    }
}

/// Storage which may already be visible to the device.
pub struct Armed {
    boot: BootIdentity,
    region: DmaRegion,
    allocation: ManuallyDrop<CoherentAllocation<u32>>,
}

impl Armed {
    pub const fn region(&self) -> DmaRegion {
        self.region
    }

    /// Call in the resource-release phase after draining all packet and
    /// command owners. A mismatched fence preserves the allocation.
    pub fn release(self, proof: &Quiesced) -> core::result::Result<(), Self> {
        if !proof.contains(self.boot) {
            return Err(self);
        }
        drop(ManuallyDrop::into_inner(self.allocation));
        Ok(())
    }

    fn zero(&mut self, region: DmaRegion) -> Result {
        let words = self.region.word_range(region).map_err(|_| EINVAL)?;
        let allocation = &*self.allocation;
        for word in words {
            kernel::dma_write!(allocation, word, = 0u32)?;
        }
        Ok(())
    }
}

enum Registers<'a> {
    Direct {
        device: &'a Io,
        ce: &'a Io,
        extents: mmio::Direct,
    },
    Hybrid {
        bar: &'a Io,
        windows: FixedWindows,
    },
}

/// Borrowed MMIO access; the platform retains the actual mapping guards.
pub struct Mapping<'a>(Registers<'a>);

impl<'a> Mapping<'a> {
    pub fn direct(device: &'a Io, ce: &'a Io) -> Result<Self> {
        let extents = mmio::Direct {
            device_bytes: u32::try_from(device.maxsize()).map_err(|_| EOVERFLOW)?,
            ce_bytes: u32::try_from(ce.maxsize()).map_err(|_| EOVERFLOW)?,
        };
        Ok(Self(Registers::Direct {
            device,
            ce,
            extents,
        }))
    }

    /// The platform has already configured the static BAR windows and
    /// holds the selector/reset serialization for the duration of setup.
    pub fn hybrid(bar: &'a Io) -> Result<Self> {
        let bytes = u32::try_from(bar.maxsize()).map_err(|_| EOVERFLOW)?;
        let selector = bar.try_read32(mmio::SELECTOR as usize)?;
        let windows = FixedWindows::verify(bytes, selector).map_err(|_| EIO)?;
        Ok(Self(Registers::Hybrid { bar, windows }))
    }

    fn resolve(&self, register: Register) -> Result<(&Io, usize)> {
        let (io, offset) = match &self.0 {
            Registers::Direct {
                device,
                ce,
                extents,
            } => {
                let reg = extents.resolve(register).map_err(|_| EINVAL)?;
                let io = match reg.space {
                    Space::Device => *device,
                    Space::CopyEngine => *ce,
                };
                (io, reg.offset)
            }
            Registers::Hybrid { bar, windows } => {
                (*bar, windows.resolve(register).map_err(|_| EINVAL)?)
            }
        };
        Ok((io, usize::try_from(offset).map_err(|_| EOVERFLOW)?))
    }
}

struct Initializer<'a> {
    mapping: Mapping<'a>,
    allocations: &'a mut [Armed],
}

impl srng_hw::Io for Initializer<'_> {
    type Error = Error;

    fn write32(&mut self, register: Register, value: u32) -> Result {
        let (io, offset) = self.mapping.resolve(register)?;
        io.try_write32(value, offset)
    }

    fn read32(&mut self, register: Register) -> Result<u32> {
        let (io, offset) = self.mapping.resolve(register)?;
        io.try_read32(offset)
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result {
        self.allocations
            .iter_mut()
            .find(|allocation| allocation.region.word_range(region).is_ok())
            .ok_or(EINVAL)?
            .zero(region)
    }

    fn publish_dma(&mut self) -> Result {
        // SAFETY: the C helper executes only the target's DMA write
        // barrier, without dereferencing any pointers.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }
}

#[derive(Debug)]
pub enum InitFailure {
    Resource(Error),
    Setup(ce_hw::InitError<Error>),
}

/// Validate real backing storage and run the complete CE setup.
/// The returned device borrows only the output witnesses; all allocations
/// stay with the platform, on success and on partial hardware failure.
pub fn initialize<'out>(
    setup: &DeviceSetup,
    mapping: Mapping<'_>,
    allocations: &mut [Armed],
    output: &'out mut [Option<Initialized>; PIPE_COUNT],
) -> core::result::Result<ce_hw::Device<'out>, InitFailure> {
    for (index, allocation) in allocations.iter().enumerate() {
        if allocation.boot != setup.boot
            || allocations[..index]
                .iter()
                .any(|previous| previous.region.overlaps(allocation.region))
        {
            return Err(InitFailure::Resource(EINVAL));
        }
    }
    let regions =
        core::iter::once(setup.read_pointers).chain(setup.memory.iter().flat_map(|memory| {
            [memory.source, memory.destination, memory.status]
                .into_iter()
                .flatten()
        }));
    for region in regions {
        if !allocations
            .iter()
            .any(|allocation| allocation.region.word_range(region).is_ok())
        {
            return Err(InitFailure::Resource(EINVAL));
        }
    }
    let plan = ce_hw::DevicePlan::new(setup).map_err(|error| InitFailure::Setup(error.into()))?;
    let mut io = Initializer {
        mapping,
        allocations,
    };
    plan.initialize(&mut io, output).map_err(InitFailure::Setup)
}

/// Exclusive coherent descriptor access. The allocation remains with the
/// platform and cannot be freed or rebound until this lease is returned.
pub struct DescriptorWords<'a> {
    storage: &'a mut Armed,
    base: usize,
    words: u32,
}

impl<'a> DescriptorWords<'a> {
    fn new(
        storage: &'a mut Armed,
        boot: BootIdentity,
        parameters: &srng_hw::Parameters,
    ) -> Result<Self> {
        if storage.boot != boot {
            return Err(EINVAL);
        }
        let words = parameters.geometry.words();
        let bytes = words.checked_mul(4).ok_or(EOVERFLOW)?;
        let region = parameters.ring.slice(0, bytes).map_err(|_| EINVAL)?;
        let range = storage.region.word_range(region).map_err(|_| EINVAL)?;
        Ok(Self {
            storage,
            base: range.start,
            words,
        })
    }

    fn index(&self, index: u32) -> Result<usize> {
        if index >= self.words {
            return Err(EINVAL);
        }
        let index = usize::try_from(index).map_err(|_| EOVERFLOW)?;
        self.base.checked_add(index).ok_or(EOVERFLOW)
    }
}

impl wireless_ath12k::ring_io::Words for DescriptorWords<'_> {
    type Error = Error;

    fn words(&self) -> u32 {
        self.words
    }

    fn read_word(&mut self, index: u32) -> Result<u32> {
        let index = self.index(index)?;
        let allocation = &*self.storage.allocation;
        kernel::dma_read!(allocation, index,).map(u32::from_le)
    }

    fn write_word(&mut self, index: u32, value: u32) -> Result {
        let index = self.index(index)?;
        let allocation = &*self.storage.allocation;
        kernel::dma_write!(allocation, index, = value.to_le())
    }
}

/// A checked doorbell submapping. The original mapping guard outlives it.
struct Doorbell<'a> {
    raw: kernel::io::IoRaw<4>,
    _mapping: &'a Io,
}

impl<'a> Doorbell<'a> {
    fn new(mapping: &'a Mapping<'_>, register: Register) -> Result<Self> {
        let (io, offset) = mapping.resolve(register)?;
        if !offset.is_multiple_of(4) || offset.checked_add(4).ok_or(EOVERFLOW)? > io.maxsize() {
            return Err(EINVAL);
        }
        let address = io.addr().checked_add(offset).ok_or(EOVERFLOW)?;
        Ok(Self {
            raw: kernel::io::IoRaw::new(address, 4)?,
            _mapping: io,
        })
    }

    fn write(&self, words: u32) {
        // SAFETY: the constructor checked alignment and the entire word
        // inside a live mapping. The shared borrow retains that mapping.
        let io = unsafe { Io::from_raw(&self.raw) };
        io.write32(words, 0);
    }
}

unsafe extern "C" {
    fn wireless_redox_dma_read_once(address: *const u32) -> u32;
    fn wireless_redox_dma_rmb();
    fn wireless_redox_mmio_mb();
}

/// One initialized UMAC pointer pair. Direction is fixed in the type.
pub struct Pointer<'a, const DESTINATION: bool> {
    remote: *const u32,
    _table: &'a Armed,
    doorbell: Doorbell<'a>,
}

impl<'a, const DESTINATION: bool> Pointer<'a, DESTINATION> {
    fn new(
        boot: BootIdentity,
        parameters: &srng_hw::Parameters,
        table: &'a Armed,
        mapping: &'a Mapping<'_>,
    ) -> Result<Self> {
        use srng_hw::Direction;
        let direction = if DESTINATION {
            Direction::Destination
        } else {
            Direction::Source
        };
        if table.boot != boot || parameters.direction != direction || parameters.remote.bytes() != 4
        {
            return Err(EINVAL);
        }
        let range = table
            .region
            .word_range(parameters.remote)
            .map_err(|_| EINVAL)?;
        let remote = table.allocation.item_from_index(range.start)?.cast_const();
        let doorbell = Doorbell::new(mapping, parameters.registers.doorbell(direction))?;
        Ok(Self {
            remote,
            _table: table,
            doorbell,
        })
    }
}

impl<const DESTINATION: bool> wireless_ath12k::srng::RemoteIo for Pointer<'_, DESTINATION> {
    fn read_remote(&mut self) -> u32 {
        // SAFETY: remote is a single checked coherent word in the retained
        // allocation. The C helper uses the kernel's hardware READ_ONCE.
        u32::from_le(unsafe { wireless_redox_dma_read_once(self.remote) })
    }

    fn acquire_remote(&mut self) {
        // SAFETY: architecture DMA read barrier, no pointer arguments.
        unsafe { wireless_redox_dma_rmb() };
    }
}

impl wireless_ath12k::srng::SourceIo for Pointer<'_, false> {
    fn publish_head(&mut self, offset_words: u32) {
        // The ordered kernel writel accessor orders descriptor writes before
        // MMIO publication, as required by the original UMAC HAL.
        self.doorbell.write(offset_words);
    }
}

impl wireless_ath12k::srng::DestinationIo for Pointer<'_, true> {
    fn publish_tail(&mut self, offset_words: u32) {
        // SAFETY: the full architecture barrier has no pointer arguments.
        // Match ath12k_hal_srng_access_end for a UMAC destination: order
        // prior descriptor reads and writes before the tail doorbell.
        unsafe { wireless_redox_mmio_mb() };
        self.doorbell.write(offset_words);
    }
}

pub type Source<'a> = wireless_ath12k::ring_io::Source<DescriptorWords<'a>, Pointer<'a, false>>;
pub type Destination<'a> =
    wireless_ath12k::ring_io::Destination<DescriptorWords<'a>, Pointer<'a, true>>;

/// Bind the initialized source to its exact descriptor and pointer storage.
/// The distinct exclusive ring lease and read-only pointer-table lease
/// prevent host-side aliasing of descriptor storage.
pub fn source<'a>(
    boot: BootIdentity,
    parameters: &srng_hw::Parameters,
    ring: &'a mut Armed,
    table: &'a Armed,
    mapping: &'a Mapping<'_>,
) -> Result<Source<'a>> {
    if ring.region.overlaps(table.region) {
        return Err(EINVAL);
    }
    let pointer = Pointer::new(boot, parameters, table, mapping)?;
    let memory = DescriptorWords::new(ring, boot, parameters)?;
    Source::new(parameters.geometry, memory, pointer).map_err(|_| EINVAL)
}

/// Bind the initialized destination to its exact descriptor and pointer storage.
pub fn destination<'a>(
    boot: BootIdentity,
    parameters: &srng_hw::Parameters,
    ring: &'a mut Armed,
    table: &'a Armed,
    mapping: &'a Mapping<'_>,
) -> Result<Destination<'a>> {
    if ring.region.overlaps(table.region) {
        return Err(EINVAL);
    }
    let pointer = Pointer::new(boot, parameters, table, mapping)?;
    let memory = DescriptorWords::new(ring, boot, parameters)?;
    Destination::new(parameters.geometry, memory, pointer).map_err(|_| EINVAL)
}
