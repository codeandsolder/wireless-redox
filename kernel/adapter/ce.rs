// SPDX-License-Identifier: GPL-2.0-only
//! Kernel DMA allocation and fixed-window MMIO for CE initialization.
//!
//! The platform keeps these resources within one device boot, serializes
//! setup against reset and selector changes, and retains armed allocations
//! even when the first register write fails. The kernel's DMA word access
//! macros avoid forming CPU slices over device-accessible memory.

use core::{
    mem::ManuallyDrop,
    ptr::NonNull,
    sync::atomic::{AtomicBool, Ordering},
};
use kernel::{
    bindings,
    device::{Bound, Device},
    dma::CoherentAllocation,
    io::{Io, IoRaw, PhysAddr},
    prelude::*,
    sync::{Arc, UniqueArc},
};
use wireless_ath12k::{
    ce_hw::{self, DeviceSetup, Initialized, PIPE_COUNT},
    dp_hw, dp_lmac,
    mmio::{self, FixedWindows},
    platform_lifecycle::Quiesced,
    srng_hw::{self, DmaRegion, Register, Space},
    transport::BootIdentity,
    wmi_init,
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

    fn zero(&self, region: DmaRegion) -> Result {
        let words = self.region.word_range(region).map_err(|_| EINVAL)?;
        let allocation = &*self.allocation;
        for word in words {
            kernel::dma_write!(allocation, word, = 0u32)?;
        }
        Ok(())
    }
}

/// An owned mapping of an exclusive platform resource. Arc references
/// keep the CPU mapping alive until the last register/doorbell user leaves.
pub struct MmioRegion {
    raw: IoRaw,
}

impl MmioRegion {
    /// # Safety
    /// The caller owns the physical device resource for this entire range,
    /// has established that it is MMIO, and will not release or remap the
    /// resource until every returned reference has been dropped.
    pub unsafe fn map(physical: PhysAddr, bytes: usize) -> Result<Arc<Self>> {
        if bytes == 0 || !physical.is_multiple_of(4) || !bytes.is_multiple_of(4) {
            return Err(EINVAL);
        }
        let length = PhysAddr::try_from(bytes).map_err(|_| EOVERFLOW)?;
        physical.checked_add(length - 1).ok_or(EOVERFLOW)?;
        // SAFETY: the caller guarantees that the full resource is valid MMIO.
        let address = NonNull::new(unsafe { bindings::ioremap(physical, bytes) }).ok_or(ENOMEM)?;
        let raw = match IoRaw::new(address.as_ptr().addr(), bytes) {
            Ok(raw) => raw,
            Err(error) => {
                // SAFETY: this is the unique mapping just created above.
                unsafe { bindings::iounmap(address.as_ptr()) };
                return Err(error);
            }
        };
        // Failure drops Self and therefore the just-created mapping.
        Ok(Arc::new(Self { raw }, GFP_KERNEL)?)
    }

    fn io(&self) -> &Io {
        // SAFETY: the ioremap result is owned until this region is dropped.
        unsafe { Io::from_raw(&self.raw) }
    }
}

impl Drop for MmioRegion {
    fn drop(&mut self) {
        // SAFETY: this object is the sole mapping owner; all Arc users are gone.
        unsafe { bindings::iounmap(self.raw.addr() as *mut c_void) };
    }
}

enum Registers {
    Direct {
        device: Arc<MmioRegion>,
        ce: Arc<MmioRegion>,
        extents: mmio::Direct,
    },
    Hybrid {
        bar: Arc<MmioRegion>,
        windows: FixedWindows,
    },
}

/// Owned register mapping for one boot. Fixed hybrid windows remain
/// unchanged until all users have been stopped and joined.
pub struct Mapping {
    boot: BootIdentity,
    registers: Registers,
}

impl Mapping {
    pub fn direct(
        boot: BootIdentity,
        device: Arc<MmioRegion>,
        ce: Arc<MmioRegion>,
    ) -> Result<Self> {
        let extents = mmio::Direct {
            device_bytes: u32::try_from(device.raw.maxsize()).map_err(|_| EOVERFLOW)?,
            ce_bytes: u32::try_from(ce.raw.maxsize()).map_err(|_| EOVERFLOW)?,
        };
        Ok(Self {
            boot,
            registers: Registers::Direct {
                device,
                ce,
                extents,
            },
        })
    }

    /// The platform has already configured the static BAR windows and
    /// holds the selector/reset serialization for the duration of setup.
    pub fn hybrid(boot: BootIdentity, bar: Arc<MmioRegion>) -> Result<Self> {
        let bytes = u32::try_from(bar.raw.maxsize()).map_err(|_| EOVERFLOW)?;
        let selector = bar.io().try_read32(mmio::SELECTOR as usize)?;
        let windows = FixedWindows::verify(bytes, selector).map_err(|_| EIO)?;
        Ok(Self {
            boot,
            registers: Registers::Hybrid { bar, windows },
        })
    }

    fn resolve(&self, register: Register) -> Result<(&Arc<MmioRegion>, usize)> {
        let (region, offset) = match &self.registers {
            Registers::Direct {
                device,
                ce,
                extents,
            } => {
                let reg = extents.resolve(register).map_err(|_| EINVAL)?;
                let region = match reg.space {
                    Space::Device => device,
                    Space::CopyEngine => ce,
                };
                (region, reg.offset)
            }
            Registers::Hybrid { bar, windows } => {
                (bar, windows.resolve(register).map_err(|_| EINVAL)?)
            }
        };
        Ok((region, usize::try_from(offset).map_err(|_| EOVERFLOW)?))
    }
}

struct Initializer<'a> {
    mapping: &'a Mapping,
    allocations: &'a mut [Armed],
}

impl srng_hw::Io for Initializer<'_> {
    type Error = Error;

    fn write32(&mut self, register: Register, value: u32) -> Result {
        let (region, offset) = self.mapping.resolve(register)?;
        region.io().try_write32(value, offset)
    }

    fn read32(&mut self, register: Register) -> Result<u32> {
        let (region, offset) = self.mapping.resolve(register)?;
        region.io().try_read32(offset)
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
    mapping: &Mapping,
    allocations: &mut [Armed],
    output: &'out mut [Option<Initialized>; PIPE_COUNT],
) -> core::result::Result<ce_hw::Device<'out>, InitFailure> {
    if mapping.boot != setup.boot {
        return Err(InitFailure::Resource(EINVAL));
    }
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

#[derive(Debug)]
pub enum DatapathInitFailure {
    Resource(Error),
    Setup(dp_hw::Error),
    Io(Error),
}

/// The shared RDP table has already moved into the HIF's Arc. Use its
/// disjoint REO pointer slots rather than allocating another RDP table.
/// On partial initialization all armed ring storage remains with the
/// platform, and the per-boot claim is never reused. The caller serializes
/// this operation with the boot lifecycle and device reset.
pub fn initialize_datapath(
    init: wmi_init::Plan,
    cmem: dp_hw::Cmem,
    mapping: &Mapping,
    pointers: &ReadPointers,
    rings: &mut [Armed; dp_hw::REO_COUNT],
    msi: [Option<srng_hw::Msi>; dp_hw::REO_COUNT],
) -> core::result::Result<dp_hw::Initialized, DatapathInitFailure> {
    let boot = init.boot();
    if mapping.boot != boot
        || pointers.storage.boot != boot
        || pointers.retired.load(Ordering::Acquire)
        || rings.iter().any(|ring| ring.boot != boot)
    {
        return Err(DatapathInitFailure::Resource(EINVAL));
    }
    let memory = dp_hw::Memory {
        rings: rings.each_ref().map(Armed::region),
        read_pointers: pointers.storage.region,
        msi,
    };
    let plan = dp_hw::Plan::new(init, cmem, memory).map_err(DatapathInitFailure::Setup)?;
    if pointers.reo_claimed.swap(true, Ordering::AcqRel) {
        return Err(DatapathInitFailure::Resource(EBUSY));
    }
    let pointer_words = pointers
        .storage
        .region
        .slice(4, 4 * dp_hw::REO_COUNT as u32)
        .map_err(|_| DatapathInitFailure::Resource(EINVAL))?;
    let mut io = DatapathInitializer {
        base: Initializer {
            mapping,
            allocations: rings,
        },
        pointers,
        pointer_words: &[pointer_words],
        write_pointers: None,
    };
    plan.initialize(&mut io).map_err(DatapathInitFailure::Io)
}

#[derive(Debug)]
pub enum LmacInitFailure {
    Resource(Error),
    Setup(dp_lmac::Error),
    Io(Error),
}

/// Prepare actual DMAC/PMAC ring storage and shared coherent pointer
/// slots. LMAC has no MMIO doorbell initialization; firmware receives
/// the addresses through the later HTT transaction.
pub fn initialize_lmac(
    hardware: &dp_hw::Initialized,
    mapping: &Mapping,
    pointers: &ReadPointers,
    write_pointers: &Armed,
    rings: &mut [Armed; dp_lmac::RING_COUNT],
    monitor_msi: Option<srng_hw::Msi>,
) -> core::result::Result<dp_lmac::Initialized, LmacInitFailure> {
    let boot = hardware.init().boot();
    if mapping.boot != boot
        || pointers.storage.boot != boot
        || pointers.storage.region != hardware.read_pointers()
        || pointers.retired.load(Ordering::Acquire)
        || !pointers.reo_claimed.load(Ordering::Acquire)
        || write_pointers.boot != boot
        || rings.iter().any(|ring| ring.boot != boot)
    {
        return Err(LmacInitFailure::Resource(EINVAL));
    }
    let memory = dp_lmac::Memory {
        rings: rings.each_ref().map(Armed::region),
        write_pointers: write_pointers.region,
        monitor_msi,
    };
    let plan = dp_lmac::Plan::new(hardware, memory).map_err(LmacInitFailure::Setup)?;
    if pointers.lmac_claimed.swap(true, Ordering::AcqRel) {
        return Err(LmacInitFailure::Resource(EBUSY));
    }
    let pointer_words = plan.rings().each_ref().map(|ring| ring.remote);
    let mut io = DatapathInitializer {
        base: Initializer {
            mapping,
            allocations: rings,
        },
        pointers,
        pointer_words: &pointer_words,
        write_pointers: Some(write_pointers),
    };
    plan.initialize(&mut io).map_err(LmacInitFailure::Io)
}

struct DatapathInitializer<'a> {
    base: Initializer<'a>,
    pointers: &'a ReadPointers,
    pointer_words: &'a [DmaRegion],
    write_pointers: Option<&'a Armed>,
}

impl srng_hw::Io for DatapathInitializer<'_> {
    type Error = Error;

    fn write32(&mut self, register: Register, value: u32) -> Result {
        srng_hw::Io::write32(&mut self.base, register, value)
    }

    fn read32(&mut self, register: Register) -> Result<u32> {
        srng_hw::Io::read32(&mut self.base, register)
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result {
        if self
            .pointer_words
            .iter()
            .any(|slot| slot.word_range(region).is_ok())
        {
            self.pointers.storage.zero(region)
        } else if let Some(wrp) = self.write_pointers
            && wrp.region.word_range(region).is_ok()
        {
            wrp.zero(region)
        } else {
            srng_hw::Io::zero_dma(&mut self.base, region)
        }
    }

    fn publish_dma(&mut self) -> Result {
        srng_hw::Io::publish_dma(&mut self.base)
    }
}

/// Exclusive coherent descriptor access, owning the original allocation.
/// It can move into a worker without borrowing the platform's storage.
pub struct DescriptorWords {
    storage: Armed,
    base: usize,
    words: u32,
}

impl DescriptorWords {
    fn new(
        input: &mut Option<Armed>,
        boot: BootIdentity,
        parameters: &srng_hw::Parameters,
    ) -> Result<Self> {
        let storage = input.as_ref().ok_or(EINVAL)?;
        if storage.boot != boot {
            return Err(EINVAL);
        }
        let words = parameters.geometry.words();
        let bytes = words.checked_mul(4).ok_or(EOVERFLOW)?;
        let region = parameters.ring.slice(0, bytes).map_err(|_| EINVAL)?;
        let range = storage.region.word_range(region).map_err(|_| EINVAL)?;
        let storage = input.take().ok_or(EINVAL)?;
        Ok(Self {
            storage,
            base: range.start,
            words,
        })
    }

    /// Return the original allocation after the enclosing ring is retired.
    pub fn into_storage(self) -> Armed {
        self.storage
    }

    fn index(&self, index: u32) -> Result<usize> {
        if index >= self.words {
            return Err(EINVAL);
        }
        let index = usize::try_from(index).map_err(|_| EOVERFLOW)?;
        self.base.checked_add(index).ok_or(EOVERFLOW)
    }
}

impl wireless_ath12k::ring_io::Words for DescriptorWords {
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

/// A checked doorbell submapping retains its original MMIO mapping.
struct Doorbell {
    raw: IoRaw<4>,
    _region: Arc<MmioRegion>,
}

impl Doorbell {
    fn new(mapping: &Mapping, register: Register) -> Result<Self> {
        let (region, offset) = mapping.resolve(register)?;
        let io = region.io();
        if !offset.is_multiple_of(4) || offset.checked_add(4).ok_or(EOVERFLOW)? > io.maxsize() {
            return Err(EINVAL);
        }
        let address = io.addr().checked_add(offset).ok_or(EOVERFLOW)?;
        Ok(Self {
            raw: IoRaw::new(address, 4)?,
            _region: region.clone(),
        })
    }

    fn write(&self, words: u32) {
        // SAFETY: the constructor checked alignment and the entire word
        // inside a live mapping. The Arc retains that mapping.
        let io = unsafe { Io::from_raw(&self.raw) };
        io.write32(words, 0);
    }
}

unsafe extern "C" {
    fn wireless_redox_dma_read_once(address: *const u32) -> u32;
    fn wireless_redox_dma_rmb();
    fn wireless_redox_mmio_mb();
}

/// The hardware-updated pointer table has no host writers after setup.
/// Every ring holds a reference to it. Only a group fence authorizes
/// freeing its allocation, and actual release waits for the last reader.
pub struct ReadPointers {
    storage: Armed,
    retired: AtomicBool,
    reo_claimed: AtomicBool,
    lmac_claimed: AtomicBool,
}

// SAFETY: the sole shared access to storage after construction is checked
// word address calculation and hardware READ_ONCE. REO pointer initialization
// has one exclusive per-boot claim, before any REO consumers are installed;
// those slots are disjoint from CE's pointer words. No slices are exposed.
// Drop can run only after the last reference is gone.
unsafe impl Sync for ReadPointers {}

impl ReadPointers {
    pub fn share(input: &mut Option<Armed>, boot: BootIdentity) -> Result<Arc<Self>> {
        if input.as_ref().ok_or(EINVAL)?.boot != boot {
            return Err(EINVAL);
        }
        // Allocate first: an allocation failure must retain the armed table.
        let arc = UniqueArc::new_uninit(GFP_KERNEL)?;
        let storage = input.take().ok_or(EINVAL)?;
        Ok(arc
            .write(Self {
                storage,
                retired: AtomicBool::new(false),
                reo_claimed: AtomicBool::new(false),
                lmac_claimed: AtomicBool::new(false),
            })
            .into())
    }

    /// Authorize deferred release only in the group's resource-release phase.
    /// No new ring may bind the old table after retirement.
    pub fn retire(&self, proof: &Quiesced) -> Result {
        if !proof.contains(self.storage.boot) {
            return Err(EINVAL);
        }
        self.retired.store(true, Ordering::Release);
        Ok(())
    }

    fn word(&self, boot: BootIdentity, region: DmaRegion) -> Result<NonNull<u32>> {
        if self.storage.boot != boot || self.retired.load(Ordering::Acquire) || region.bytes() != 4
        {
            return Err(EINVAL);
        }
        let range = self.storage.region.word_range(region).map_err(|_| EINVAL)?;
        NonNull::new(self.storage.allocation.item_from_index(range.start)?).ok_or(EINVAL)
    }
}

impl Drop for ReadPointers {
    fn drop(&mut self) {
        if self.retired.load(Ordering::Acquire) {
            // SAFETY: the matching group fence authorized release and this
            // is the last Arc. The allocation has never been taken before;
            // Armed's remaining destructor cannot free it a second time.
            unsafe { ManuallyDrop::drop(&mut self.storage.allocation) };
        }
    }
}

/// One initialized UMAC pointer pair. Direction is fixed in the type.
pub struct Pointer<const DESTINATION: bool> {
    remote: NonNull<u32>,
    _table: Arc<ReadPointers>,
    doorbell: Doorbell,
}

// SAFETY: remote points into the retained shared read-only pointer table.
// CPU reads use READ_ONCE; the doorbell mapping is also retained. Moving
// the exclusive ring backend to another worker does not invalidate either.
unsafe impl<const DESTINATION: bool> Send for Pointer<DESTINATION> {}

impl<const DESTINATION: bool> Pointer<DESTINATION> {
    fn new(
        boot: BootIdentity,
        parameters: &srng_hw::Parameters,
        table: &Arc<ReadPointers>,
        mapping: &Mapping,
    ) -> Result<Self> {
        use srng_hw::Direction;
        let direction = if DESTINATION {
            Direction::Destination
        } else {
            Direction::Source
        };
        if mapping.boot != boot || parameters.direction != direction {
            return Err(EINVAL);
        }
        let remote = table.word(boot, parameters.remote)?;
        let doorbell = Doorbell::new(mapping, parameters.registers.doorbell(direction))?;
        Ok(Self {
            remote,
            _table: table.clone(),
            doorbell,
        })
    }
}

impl<const DESTINATION: bool> wireless_ath12k::srng::RemoteIo for Pointer<DESTINATION> {
    fn read_remote(&mut self) -> u32 {
        // SAFETY: remote is a single checked coherent word in the retained
        // allocation. The C helper uses the kernel's hardware READ_ONCE.
        u32::from_le(unsafe { wireless_redox_dma_read_once(self.remote.as_ptr()) })
    }

    fn acquire_remote(&mut self) {
        // SAFETY: architecture DMA read barrier, no pointer arguments.
        unsafe { wireless_redox_dma_rmb() };
    }
}

impl wireless_ath12k::srng::SourceIo for Pointer<false> {
    fn publish_head(&mut self, offset_words: u32) {
        // The ordered kernel writel accessor orders descriptor writes before
        // MMIO publication, as required by the original UMAC HAL.
        self.doorbell.write(offset_words);
    }
}

impl wireless_ath12k::srng::DestinationIo for Pointer<true> {
    fn publish_tail(&mut self, offset_words: u32) {
        // SAFETY: the full architecture barrier has no pointer arguments.
        // Match ath12k_hal_srng_access_end for a UMAC destination: order
        // prior descriptor reads and writes before the tail doorbell.
        unsafe { wireless_redox_mmio_mb() };
        self.doorbell.write(offset_words);
    }
}

pub type Source = wireless_ath12k::ring_io::Source<DescriptorWords, Pointer<false>>;
pub type Destination = wireless_ath12k::ring_io::Destination<DescriptorWords, Pointer<true>>;

/// Bind the initialized source to its exact descriptor and pointer storage.
/// All resources remain with the input on validation failure.
pub fn source(
    boot: BootIdentity,
    parameters: &srng_hw::Parameters,
    ring: &mut Option<Armed>,
    table: &Arc<ReadPointers>,
    mapping: &Mapping,
) -> Result<Source> {
    let (memory, pointer) = parts(boot, parameters, ring, table, mapping)?;
    let mut input = Some((memory, pointer));
    match Source::new(parameters.geometry, &mut input) {
        Ok(source) => Ok(source),
        Err(_) => {
            *ring = input.take().map(|(memory, _)| memory.into_storage());
            Err(EINVAL)
        }
    }
}

/// Bind the initialized destination to its exact descriptor and pointer storage.
pub fn destination(
    boot: BootIdentity,
    parameters: &srng_hw::Parameters,
    ring: &mut Option<Armed>,
    table: &Arc<ReadPointers>,
    mapping: &Mapping,
) -> Result<Destination> {
    let (memory, pointer) = parts(boot, parameters, ring, table, mapping)?;
    let mut input = Some((memory, pointer));
    match Destination::new(parameters.geometry, &mut input) {
        Ok(destination) => Ok(destination),
        Err(_) => {
            *ring = input.take().map(|(memory, _)| memory.into_storage());
            Err(EINVAL)
        }
    }
}

fn parts<const DESTINATION: bool>(
    boot: BootIdentity,
    parameters: &srng_hw::Parameters,
    ring: &mut Option<Armed>,
    table: &Arc<ReadPointers>,
    mapping: &Mapping,
) -> Result<(DescriptorWords, Pointer<DESTINATION>)> {
    if ring
        .as_ref()
        .ok_or(EINVAL)?
        .region
        .overlaps(table.storage.region)
    {
        return Err(EINVAL);
    }
    let pointer = Pointer::new(boot, parameters, table, mapping)?;
    let memory = DescriptorWords::new(ring, boot, parameters)?;
    Ok((memory, pointer))
}

/// Kernel-owned, fixed-size CE packet owner slots. Unlike a borrowed
/// slice, this allocation can move with the ring into a worker.
pub struct Slots<T>(KVec<wireless_ath12k::ce_owner::OwnerSlot<T>>);

impl<T> Slots<T> {
    pub fn allocate(entries: u32) -> Result<Self> {
        let count = usize::try_from(entries).map_err(|_| EOVERFLOW)?;
        let mut slots = KVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(wireless_ath12k::ce_owner::OwnerSlot::default(), GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}

impl<T> AsRef<[wireless_ath12k::ce_owner::OwnerSlot<T>]> for Slots<T> {
    fn as_ref(&self) -> &[wireless_ath12k::ce_owner::OwnerSlot<T>] {
        self.0.as_slice()
    }
}

impl<T> AsMut<[wireless_ath12k::ce_owner::OwnerSlot<T>]> for Slots<T> {
    fn as_mut(&mut self) -> &mut [wireless_ath12k::ce_owner::OwnerSlot<T>] {
        self.0.as_mut_slice()
    }
}

/// Concrete pipe owners for the kernel CE workers. Their resource types
/// own mappings and slots rather than borrow a platform stack frame.
pub type Tx =
    wireless_ath12k::ce_owner::Tx<super::streaming::Tx, Source, Slots<super::streaming::Tx>>;
pub type Rx = wireless_ath12k::ce_owner::Rx<
    super::streaming::Rx,
    Source,
    Destination,
    Slots<super::streaming::Rx>,
>;

// Compiled by the target probe even though the hardware service is not
// started. This prevents a non-Send or borrowed adapter from silently
// becoming part of the actual workqueue state.
fn worker_resource_types() {
    fn require<T: Send + 'static>() {}
    require::<Tx>();
    require::<Rx>();
    require::<super::streaming::DeviceRef>();
}
