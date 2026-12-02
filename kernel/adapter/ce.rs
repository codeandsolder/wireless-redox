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
    cookie_hw, dp_hw, dp_idle, dp_lmac, dp_resources,
    mmio::{self, FixedWindows},
    platform_lifecycle::Quiesced,
    reo, reo_lookup, rx_link, rx_owner, rx_reinject,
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

fn release_slots(allocations: &mut [Option<Armed>], proof: &Quiesced) -> Result {
    if allocations
        .iter()
        .flatten()
        .any(|allocation| !proof.contains(allocation.boot))
    {
        return Err(EINVAL);
    }
    for allocation in allocations.iter_mut().filter_map(Option::take) {
        // Matching fence checked for every allocation before moving any.
        drop(ManuallyDrop::into_inner(allocation.allocation));
    }
    Ok(())
}

/// Allocate a fixed inventory with automatic rollback before any DMA
/// storage is armed. No allocation can fail after converting the set.
struct PreparedSet<const N: usize>([Option<Prepared>; N]);

impl<const N: usize> PreparedSet<N> {
    fn allocate(device: &Device<Bound>, boot: BootIdentity, bytes: [u32; N]) -> Result<Self> {
        let mut slots = [const { None }; N];
        for (slot, bytes) in slots.iter_mut().zip(bytes) {
            *slot = Some(Prepared::allocate(device, boot, bytes)?);
        }
        Ok(Self(slots))
    }

    fn regions(&self) -> impl Iterator<Item = DmaRegion> + '_ {
        self.0.iter().flatten().map(Prepared::region)
    }

    fn arm(self) -> [Option<Armed>; N] {
        self.0.map(|slot| slot.map(Prepared::arm))
    }
}

/// All profile-sized datapath coherent allocations and host link states.
/// CE has already established the one shared RDP table. Before arming,
/// dropping this inventory releases every allocation normally.
pub struct PreparedDatapath {
    init: wmi_init::Plan,
    umac: PreparedSet<{ dp_hw::RING_COUNT }>,
    lmac: PreparedSet<{ dp_lmac::RING_COUNT }>,
    write: Prepared,
    idle: PreparedSet<{ dp_resources::IDLE_ALLOCATIONS }>,
    link_slots: [Option<LinkSlots>; dp_idle::MAX_BANKS],
    lookup: PreparedSet<{ reo_lookup::TABLES }>,
    lookup_entries: LookupEntries,
}

impl PreparedDatapath {
    pub fn allocate(
        device: &Device<Bound>,
        init: wmi_init::Plan,
        read: &ReadPointers,
    ) -> Result<Self> {
        let boot = init.boot();
        if read.table.storage.boot != boot
            || read.table.retired.load(Ordering::Acquire)
            || read.table.storage.region.bytes() < dp_resources::READ_POINTER_BYTES
        {
            return Err(EINVAL);
        }
        let layout = dp_resources::Layout::new(init.profile()).map_err(|_| EINVAL)?;
        let umac = PreparedSet::allocate(device, boot, layout.umac)?;
        let lmac = PreparedSet::allocate(device, boot, layout.lmac)?;
        let write = Prepared::allocate(device, boot, layout.write_pointers)?;
        let idle = PreparedSet::allocate(device, boot, layout.idle)?;
        let lookup = PreparedSet::allocate(device, boot, layout.lookup)?;
        let lookup_entries = LookupEntries::allocate()?;
        let mut link_slots = [const { None }; dp_idle::MAX_BANKS];
        for (slot, count) in link_slots.iter_mut().zip(layout.link_counts) {
            *slot = Some(LinkSlots::allocate(count)?);
        }
        let allocations = umac
            .regions()
            .chain(lmac.regions())
            .chain(core::iter::once(write.region()))
            .chain(idle.regions())
            .chain(lookup.regions());
        // Check the entire inventory, not merely each ring family's subset.
        // Restart the small iterator rather than allocating another table.
        for (index, region) in allocations.enumerate() {
            if region.overlaps(read.table.storage.region)
                || umac
                    .regions()
                    .chain(lmac.regions())
                    .chain(core::iter::once(write.region()))
                    .chain(idle.regions())
                    .chain(lookup.regions())
                    .take(index)
                    .any(|other| other.overlaps(region))
            {
                return Err(EINVAL);
            }
        }
        if idle
            .regions()
            .skip(1)
            .any(|region| !region.address().is_multiple_of(rx_link::BYTES as u64))
        {
            return Err(EINVAL);
        }
        if lookup
            .regions()
            .any(|region| region.address() == 0 || !region.address().is_multiple_of(256))
        {
            return Err(EINVAL);
        }
        Ok(Self {
            init,
            umac,
            lmac,
            write,
            idle,
            link_slots,
            lookup,
            lookup_entries,
        })
    }

    /// The platform retains the returned inventory through partial setup
    /// failures. Moving individual slots into workers transfers ownership,
    /// never allocates a replacement coherent descriptor region.
    pub fn arm(self) -> DatapathStorage {
        DatapathStorage {
            init: self.init,
            umac: self.umac.arm(),
            lmac: self.lmac.arm(),
            write: Some(self.write.arm()),
            idle: Some(IdleStorage {
                allocations: self.idle.arm(),
                slots: self.link_slots,
                prepared: None,
            }),
            lookup: Some(LookupStorage {
                boot: self.init.boot(),
                allocations: self.lookup.arm(),
                entries: Some(self.lookup_entries),
                owner: None,
            }),
            phase: DatapathPhase::Prepared,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DatapathPhase {
    Prepared,
    Attempted,
    Initialized,
    Retired,
}

pub struct DatapathStorage {
    init: wmi_init::Plan,
    umac: [Option<Armed>; dp_hw::RING_COUNT],
    lmac: [Option<Armed>; dp_lmac::RING_COUNT],
    write: Option<Armed>,
    idle: Option<IdleStorage>,
    lookup: Option<LookupStorage>,
    phase: DatapathPhase,
}

#[derive(Debug)]
pub enum DatapathFailure {
    Resource(Error),
    Umac(DatapathInitFailure),
    Lmac(LmacInitFailure),
    Idle(IdleInitFailure),
    Lookup(reo_lookup::Failure<Error>),
}

/// The idle owner is now independent of the setup stack. The UMAC and
/// LMAC witnesses transfer into their respective binding inventories.
pub struct DatapathHardware {
    pub umac: Option<dp_hw::Initialized>,
    pub lmac: Option<dp_lmac::Initialized>,
    pub idle: IdleBanks,
    pub lookup: LookupStorage,
}

impl DatapathStorage {
    /// Initialize once, retaining every armed slot on failure. The platform
    /// serializes this whole operation with firmware and device recovery.
    pub fn initialize(
        &mut self,
        cmem: dp_hw::Cmem,
        device: u8,
        mapping: &Mapping,
        read: &ReadPointers,
        msi: Option<dp_hw::MsiRange>,
    ) -> core::result::Result<DatapathHardware, DatapathFailure> {
        if self.phase != DatapathPhase::Prepared {
            return Err(DatapathFailure::Resource(EBUSY));
        }
        if device >= 3
            || cmem.boot() != self.init.boot()
            || mapping.boot != self.init.boot()
            || read.table.storage.boot != self.init.boot()
            || read.table.storage.region.bytes() < dp_resources::READ_POINTER_BYTES
        {
            return Err(DatapathFailure::Resource(EINVAL));
        }
        let write = self
            .write
            .as_ref()
            .ok_or(DatapathFailure::Resource(EINVAL))?;
        self.phase = DatapathPhase::Attempted;
        let umac = initialize_datapath(self.init, cmem, mapping, read, &self.umac, msi)
            .map_err(DatapathFailure::Umac)?;
        let lmac = initialize_lmac(&umac, mapping, read, write, &self.lmac)
            .map_err(DatapathFailure::Lmac)?;
        self.lookup
            .as_mut()
            .ok_or(DatapathFailure::Resource(EINVAL))?
            .initialize(&umac, mapping)
            .map_err(DatapathFailure::Lookup)?;
        let idle = initialize_idle(&umac, device, mapping, read, &mut self.idle)
            .map_err(DatapathFailure::Idle)?;
        self.phase = DatapathPhase::Initialized;
        Ok(DatapathHardware {
            umac: Some(umac),
            lmac: Some(lmac),
            idle,
            lookup: self
                .lookup
                .take()
                .ok_or(DatapathFailure::Resource(EINVAL))?,
        })
    }

    pub fn umac_slot(&mut self, role: dp_hw::Role) -> Result<&mut Option<Armed>> {
        if self.phase != DatapathPhase::Initialized {
            return Err(EINVAL);
        }
        let index = dp_hw::RINGS
            .iter()
            .position(|spec| spec.role == role)
            .ok_or(EINVAL)?;
        self.umac.get_mut(index).ok_or(EINVAL)
    }

    pub fn lmac_slot(&mut self, kind: dp_lmac::Kind) -> Result<&mut Option<Armed>> {
        if self.phase != DatapathPhase::Initialized {
            return Err(EINVAL);
        }
        let index = match kind {
            dp_lmac::Kind::Refill => 0,
            dp_lmac::Kind::MonitorBuffer => 1,
            dp_lmac::Kind::MonitorDestination => 2,
        };
        Ok(&mut self.lmac[index])
    }

    pub fn write_pointers(&mut self) -> Result<&mut Option<Armed>> {
        if self.phase != DatapathPhase::Initialized {
            return Err(EINVAL);
        }
        Ok(&mut self.write)
    }

    /// Release only leftover, unbound allocations in the group resource
    /// release phase. Successful worker bindings own their own storage.
    pub fn release(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.init.boot())
            || self
                .umac
                .iter()
                .chain(&self.lmac)
                .chain(core::iter::once(&self.write))
                .flatten()
                .any(|allocation| !proof.contains(allocation.boot))
        {
            return Err(EINVAL);
        }
        if let Some(idle) = &mut self.idle {
            idle.release(proof)?;
        }
        if let Some(lookup) = &mut self.lookup {
            lookup.release(proof)?;
        }
        release_slots(&mut self.umac, proof)?;
        release_slots(&mut self.lmac, proof)?;
        release_slots(core::slice::from_mut(&mut self.write), proof)?;
        self.phase = DatapathPhase::Retired;
        Ok(())
    }
}

/// CPU-only identity metadata does not require physically contiguous pages.
pub struct LookupEntries(KVVec<Option<reo_lookup::Entry>>);

impl LookupEntries {
    fn allocate() -> Result<Self> {
        let mut entries = KVVec::with_capacity(reo_lookup::SLOTS, GFP_KERNEL)?;
        for _ in 0..reo_lookup::SLOTS {
            entries.push(None, GFP_KERNEL)?;
        }
        Ok(Self(entries))
    }
}

impl AsRef<[Option<reo_lookup::Entry>]> for LookupEntries {
    fn as_ref(&self) -> &[Option<reo_lookup::Entry>] {
        self.0.as_slice()
    }
}

impl AsMut<[Option<reo_lookup::Entry>]> for LookupEntries {
    fn as_mut(&mut self) -> &mut [Option<reo_lookup::Entry>] {
        self.0.as_mut_slice()
    }
}

/// The two coherent REO lookup tables and their boot-bound queue identities.
/// The platform serializes these operations with peer/queue admission.
pub struct LookupStorage {
    boot: BootIdentity,
    allocations: [Option<Armed>; reo_lookup::TABLES],
    entries: Option<LookupEntries>,
    owner: Option<reo_lookup::Owner<LookupEntries>>,
}

impl LookupStorage {
    fn initialize(
        &mut self,
        hardware: &dp_hw::Initialized,
        mapping: &Mapping,
    ) -> core::result::Result<(), reo_lookup::Failure<Error>> {
        use reo_lookup::Failure;
        if self.boot != hardware.init().boot() || self.boot != mapping.boot || self.owner.is_some()
        {
            return Err(Failure::State(reo_lookup::Error::Boot));
        }
        let regions = regions(&self.allocations, self.boot).map_err(Failure::Io)?;
        let entries = self
            .entries
            .take()
            .ok_or(Failure::State(reo_lookup::Error::State))?;
        self.owner =
            Some(reo_lookup::Owner::new(hardware, regions, entries).map_err(Failure::State)?);
        let mut io = Initializer {
            mapping,
            allocations: Allocations::Slots(&self.allocations),
        };
        self.owner
            .as_mut()
            .ok_or(Failure::State(reo_lookup::Error::State))?
            .initialize(&mut io)
    }

    pub fn owner(&self) -> Option<&reo_lookup::Owner<LookupEntries>> {
        self.owner.as_ref()
    }

    /// The caller retains the queue owner before publication. An I/O error
    /// closes this lookup and requires lifecycle recovery, not queue free.
    pub fn install<T>(
        &mut self,
        queue: &reo::Queue<T>,
        mapping: &Mapping,
    ) -> core::result::Result<(), reo_lookup::Failure<Error>> {
        use reo_lookup::Failure;
        if mapping.boot != self.boot {
            return Err(Failure::State(reo_lookup::Error::Boot));
        }
        let mut io = Initializer {
            mapping,
            allocations: Allocations::Slots(&self.allocations),
        };
        self.owner
            .as_mut()
            .ok_or(Failure::State(reo_lookup::Error::State))?
            .install(queue, &mut io)
    }

    /// Prevent new queue users before detaching its exact lookup reference.
    /// A failed update leaves the queue in its previous retirement state.
    pub fn detach<T>(
        &mut self,
        queue: &mut reo::Queue<T>,
        now_ms: u64,
        mapping: &Mapping,
    ) -> core::result::Result<(), reo::QueueStageError<reo_lookup::Failure<Error>>> {
        use reo_lookup::Failure;
        queue.detach(now_ms, |allocation| {
            if mapping.boot != self.boot {
                return Err(Failure::State(reo_lookup::Error::Boot));
            }
            let mut io = Initializer {
                mapping,
                allocations: Allocations::Slots(&self.allocations),
            };
            self.owner
                .as_mut()
                .ok_or(Failure::State(reo_lookup::Error::State))?
                .unlink(allocation, &mut io)
                .map(|_| ())
        })
    }

    pub fn release(&mut self, proof: &Quiesced) -> Result {
        if !proof.contains(self.boot) {
            return Err(EINVAL);
        }
        if let Some(owner) = &mut self.owner {
            owner.retire(proof).map_err(|_| EINVAL)?;
        }
        release_slots(&mut self.allocations, proof)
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

/// Checked access to the already mapped hybrid BAR. Static CE/UMAC
/// users may continue accessing their fixed windows; the mutable Mapping
/// borrow excludes other dynamic-selector users during group setup.
struct CookieBar<'a>(&'a MmioRegion);

impl mmio::BarIo for CookieBar<'_> {
    fn read32(&mut self, offset: u32) -> core::result::Result<u32, mmio::Error> {
        self.0
            .io()
            .try_read32(offset as usize)
            .map_err(|_| mmio::Error::Access)
    }

    fn write32(&mut self, offset: u32, value: u32) -> core::result::Result<(), mmio::Error> {
        self.0
            .io()
            .try_write32(value, offset as usize)
            .map_err(|_| mmio::Error::Access)
    }

    fn delay_millisecond(&mut self) {
        // SAFETY: the helper performs a busy delay without dereferencing any pointer.
        unsafe { wireless_redox_delay_ms() };
    }
}

unsafe extern "C" {
    fn wireless_redox_delay_ms();
}

enum CookieCmem<'a> {
    Direct(&'a MmioRegion),
    Hybrid(mmio::Hybrid<CookieBar<'a>>),
}

impl<'a> CookieCmem<'a> {
    fn new(mapping: &'a mut Mapping, cmem: dp_hw::Cmem) -> Result<Self> {
        if mapping.boot != cmem.boot() {
            return Err(EINVAL);
        }
        let base = cmem.base();
        let last = base.checked_add(dp_hw::PPT_BYTES - 4).ok_or(EOVERFLOW)?;
        match &mut mapping.registers {
            Registers::Direct {
                device, extents, ..
            } => {
                for offset in [base, last] {
                    extents
                        .resolve(Register {
                            space: Space::Device,
                            offset,
                        })
                        .map_err(|_| EINVAL)?;
                }
                Ok(Self::Direct(device))
            }
            Registers::Hybrid { bar, .. } => {
                for offset in (base..=last).step_by(4) {
                    mmio::hybrid_cmem(offset).map_err(|_| EINVAL)?;
                }
                let bytes = u32::try_from(bar.raw.maxsize()).map_err(|_| EOVERFLOW)?;
                let access = mmio::Hybrid::attach(CookieBar(bar), bytes).map_err(|_| EIO)?;
                Ok(Self::Hybrid(access))
            }
        }
    }

    fn write(&mut self, address: u32, word: u32) -> Result {
        match self {
            Self::Direct(region) => region.io().try_write32(word, address as usize),
            Self::Hybrid(bar) => bar.write_cmem(address, word).map_err(|_| EIO),
        }
    }
}

/// Borrow the armed local SPT allocations in layout order and hold the
/// exclusive dynamic CMEM access for one member of a quiescent group.
/// Partner DMA mappings must retain the same backing pages until the
/// group fence; their validated addresses are supplied in the table.
pub struct CookieDevice<'a> {
    cmem: dp_hw::Cmem,
    access: CookieCmem<'a>,
    pages: &'a [Armed],
    current_page: usize,
}

impl<'a> CookieDevice<'a> {
    pub fn new(
        mapping: &'a mut Mapping,
        table: &cookie_hw::Table<'_>,
        pages: &'a [Armed],
    ) -> Result<Self> {
        let device = Self {
            cmem: table.cmem,
            access: CookieCmem::new(mapping, table.cmem)?,
            pages,
            current_page: 0,
        };
        if !device.matches(table) {
            return Err(EINVAL);
        }
        Ok(device)
    }

    fn matches(&self, table: &cookie_hw::Table<'_>) -> bool {
        self.cmem == table.cmem
            && self.pages.len() == table.pages.len()
            && self
                .pages
                .iter()
                .zip(table.pages)
                .all(|(allocation, page)| {
                    allocation.boot == self.cmem.boot() && allocation.region == page.local.region()
                })
    }

    fn write_spt(&mut self, region: DmaRegion, entry: u16, identity: u64) -> Result {
        if entry >= wireless_ath12k::cookie::SPT_ENTRIES {
            return Err(EINVAL);
        }
        if self
            .pages
            .get(self.current_page)
            .is_none_or(|page| page.region != region)
        {
            self.current_page = self
                .pages
                .iter()
                .position(|page| page.region == region)
                .ok_or(EINVAL)?;
        }
        let page = self.pages.get(self.current_page).ok_or(EINVAL)?;
        let word = usize::from(entry) * 2;
        let [a, b, c, d, e, f, g, h] = identity.to_le_bytes();
        let low = u32::from_le_bytes([a, b, c, d]).to_le();
        let high = u32::from_le_bytes([e, f, g, h]).to_le();
        let allocation = &*page.allocation;
        kernel::dma_write!(allocation, word, = low)?;
        kernel::dma_write!(allocation, word + 1, = high)
    }
}

struct CookieIo<'a, 'b>(&'a mut [CookieDevice<'b>]);

impl<'a, 'b> CookieIo<'a, 'b> {
    fn device(&mut self, boot: BootIdentity) -> Result<&mut CookieDevice<'b>> {
        self.0
            .iter_mut()
            .find(|device| device.cmem.boot() == boot)
            .ok_or(EINVAL)
    }
}

impl cookie_hw::Io for CookieIo<'_, '_> {
    type Error = Error;

    fn write_spt(
        &mut self,
        boot: BootIdentity,
        page: DmaRegion,
        entry: u16,
        identity: u64,
    ) -> Result {
        self.device(boot)?.write_spt(page, entry, identity)
    }

    fn publish_dma(&mut self, boot: BootIdentity) -> Result {
        self.device(boot)?;
        // SAFETY: the helper orders all preceding coherent writes.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }

    fn write_ppt(&mut self, boot: BootIdentity, address: u32, word: u32) -> Result {
        self.device(boot)?.access.write(address, word)
    }
}

/// Publish the already validated group inventory using its real allocations.
/// Failure preserves all armed storage; only group fencing authorizes release.
pub fn program_cookie_tables<'a>(
    tables: cookie_hw::Tables<'a>,
    devices: &mut [CookieDevice<'_>],
) -> Result<cookie_hw::Programmed<'a>> {
    if devices.len() != tables.tables().len()
        || !devices
            .iter()
            .zip(tables.tables())
            .all(|(device, table)| device.matches(table))
    {
        return Err(EINVAL);
    }
    tables.program(&mut CookieIo(devices))
}

enum Allocations<'a> {
    Flat(&'a [Armed]),
    Slots(&'a [Option<Armed>]),
}

impl Allocations<'_> {
    fn find(&self, region: DmaRegion) -> Option<&Armed> {
        let matches = |allocation: &&Armed| allocation.region.word_range(region).is_ok();
        match self {
            Self::Flat(allocations) => allocations.iter().find(matches),
            Self::Slots(allocations) => allocations.iter().flatten().find(matches),
        }
    }
}

struct Initializer<'a> {
    mapping: &'a Mapping,
    allocations: Allocations<'a>,
}

fn regions<const N: usize>(
    rings: &[Option<Armed>; N],
    boot: BootIdentity,
) -> Result<[DmaRegion; N]> {
    let first = rings.first().and_then(Option::as_ref).ok_or(EINVAL)?.region;
    let mut regions = [first; N];
    for (region, ring) in regions.iter_mut().zip(rings) {
        let ring = ring.as_ref().ok_or(EINVAL)?;
        if ring.boot != boot {
            return Err(EINVAL);
        }
        *region = ring.region;
    }
    Ok(regions)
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
        self.allocations.find(region).ok_or(EINVAL)?.zero(region)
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
        allocations: Allocations::Flat(allocations),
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
/// disjoint UMAC pointer slots rather than allocating another RDP table.
/// On partial initialization all armed ring storage remains with the
/// platform, and the per-boot claim is never reused. The caller serializes
/// this operation with the boot lifecycle and device reset.
pub fn initialize_datapath(
    init: wmi_init::Plan,
    cmem: dp_hw::Cmem,
    mapping: &Mapping,
    pointers: &ReadPointers,
    rings: &[Option<Armed>; dp_hw::RING_COUNT],
    msi: Option<dp_hw::MsiRange>,
) -> core::result::Result<dp_hw::Initialized, DatapathInitFailure> {
    let boot = init.boot();
    if mapping.boot != boot
        || pointers.table.storage.boot != boot
        || pointers.table.retired.load(Ordering::Acquire)
    {
        return Err(DatapathInitFailure::Resource(EINVAL));
    }
    let memory = dp_hw::Memory {
        rings: regions(rings, boot).map_err(DatapathInitFailure::Resource)?,
        read_pointers: pointers.table.storage.region,
        msi,
    };
    let plan = dp_hw::Plan::new(init, cmem, &memory).map_err(DatapathInitFailure::Setup)?;
    if pointers.umac_claimed.swap(true, Ordering::AcqRel) {
        return Err(DatapathInitFailure::Resource(EBUSY));
    }
    let pointer_words = plan.parameters().map(|ring| ring.remote);
    let mut io = DatapathInitializer {
        base: Initializer {
            mapping,
            allocations: Allocations::Slots(rings),
        },
        pointers,
        pointer_words: &pointer_words,
        write_pointers: None,
    };
    plan.initialize(&mut io).map_err(DatapathInitFailure::Io)
}

#[derive(Debug)]
pub enum IdleInitFailure {
    Resource(Error),
    Setup(dp_idle::Error),
    Io(dp_idle::InitError<Error>),
}

/// Owned, allocated link-state storage; independent of the setup stack.
pub struct LinkSlots(KVec<rx_link::State>);

impl LinkSlots {
    fn allocate(count: u16) -> Result<Self> {
        let mut slots = KVec::with_capacity(usize::from(count), GFP_KERNEL)?;
        for _ in 0..count {
            slots.push(rx_link::State::Vacant, GFP_KERNEL)?;
        }
        Ok(Self(slots))
    }
}

impl AsRef<[rx_link::State]> for LinkSlots {
    fn as_ref(&self) -> &[rx_link::State] {
        self.0.as_slice()
    }
}

impl AsMut<[rx_link::State]> for LinkSlots {
    fn as_mut(&mut self) -> &mut [rx_link::State] {
        self.0.as_mut_slice()
    }
}

/// Failed initialization retains both armed DMA and the complete native
/// attempted ownership state. This inventory is not reusable in the boot.
pub struct IdleStorage {
    allocations: [Option<Armed>; dp_resources::IDLE_ALLOCATIONS],
    slots: [Option<LinkSlots>; dp_idle::MAX_BANKS],
    prepared: Option<dp_idle::Prepared<LinkSlots>>,
}

impl IdleStorage {
    pub fn release(&mut self, proof: &Quiesced) -> Result {
        if let Some(prepared) = &mut self.prepared {
            prepared.retire(proof).map_err(|_| EINVAL)?;
        }
        release_slots(&mut self.allocations, proof)
    }
}

/// Publish the hardware idle list and transfer its actual allocations and
/// state into a worker-owned object. Failure leaves input armed and intact.
pub fn initialize_idle(
    hardware: &dp_hw::Initialized,
    device: u8,
    mapping: &Mapping,
    pointers: &ReadPointers,
    input: &mut Option<IdleStorage>,
) -> core::result::Result<IdleBanks, IdleInitFailure> {
    let boot = hardware.init().boot();
    let storage = input.as_mut().ok_or(IdleInitFailure::Resource(EINVAL))?;
    if mapping.boot != boot
        || pointers.table.storage.boot != boot
        || pointers.table.storage.region != hardware.read_pointers()
        || pointers.table.retired.load(Ordering::Acquire)
        || !pointers.umac_claimed.load(Ordering::Acquire)
        || storage.prepared.is_some()
    {
        return Err(IdleInitFailure::Resource(EINVAL));
    }
    let [ring, first, second] =
        regions(&storage.allocations, boot).map_err(IdleInitFailure::Resource)?;
    let plan = dp_idle::Plan::new(hardware, device, ring, &[first, second])
        .map_err(IdleInitFailure::Setup)?;
    let pointer_words = [plan.parameters().remote];
    if pointers.idle_claimed.swap(true, Ordering::AcqRel) {
        return Err(IdleInitFailure::Resource(EBUSY));
    }
    storage.prepared = Some(
        plan.prepare(&mut storage.slots)
            .map_err(IdleInitFailure::Setup)?,
    );
    let mut io = DatapathInitializer {
        base: Initializer {
            mapping,
            allocations: Allocations::Slots(&storage.allocations),
        },
        pointers,
        pointer_words: &pointer_words,
        write_pointers: None,
    };
    let initialized = storage
        .prepared
        .as_mut()
        .ok_or(IdleInitFailure::Resource(EINVAL))?
        .initialize(&mut io)
        .map_err(IdleInitFailure::Io)?;
    let storage = input.take().ok_or(IdleInitFailure::Resource(EINVAL))?;
    Ok(IdleBanks {
        initialized,
        allocations: storage.allocations,
    })
}

/// Real link bank owner, movable into a long-lived worker.
pub struct IdleBanks {
    initialized: dp_idle::Initialized<LinkSlots>,
    allocations: [Option<Armed>; dp_resources::IDLE_ALLOCATIONS],
}

impl IdleBanks {
    pub const fn initialized(&self) -> &dp_idle::Initialized<LinkSlots> {
        &self.initialized
    }

    pub fn release(&mut self, proof: &Quiesced) -> Result {
        self.retire(proof)?;
        release_slots(&mut self.allocations, proof)
    }

    /// Read the next exception descriptor from its checked coherent bank.
    /// The caller has already selected the origin radio from the group.
    pub fn advance(
        &mut self,
        chain: &mut rx_link::Chain<'_>,
    ) -> core::result::Result<bool, rx_link::StepError<rx_link::MemoryError<Error>>> {
        let address = chain.pending_address().map_err(rx_link::StepError::Chain)?;
        let cookie = rx_link::LinkCookie::decode(address.cookie)
            .map_err(|error| rx_link::StepError::Chain(rx_link::ChainError::Link(error)))?;
        let (pool, mut memory) = self
            .bank(cookie.bank())
            .map_err(|error| rx_link::StepError::Read(rx_link::MemoryError::Access(error)))?;
        chain.advance(pool, |pool, claim| memory.snapshot(pool, claim))
    }

    /// Retain the same link, packet and entrance ring on either coherent
    /// write failure. The native transaction alone publishes the head.
    pub fn reinject<T, Q, K>(
        &mut self,
        packets: &mut rx_owner::Pool<'_, T>,
        queue: &wireless_ath12k::reo::Queue<Q>,
        live: &wireless_ath12k::rx_fragment::Live<'_, '_, K>,
        ring: &mut wireless_ath12k::srng::Source<Source>,
        pending: &mut Option<rx_reinject::Request<T>>,
    ) -> core::result::Result<rx_owner::RefillReport<ReinjectWrite>, ReinjectFailure>
    where
        T: wireless_ath12k::rx_fragment::ReplayOwner,
    {
        let request = pending
            .as_ref()
            .ok_or(ReinjectFailure::Owner(rx_owner::Error::MissingBuffer))?;
        let cookie = rx_link::LinkCookie::decode(request.link().address().cookie)
            .map_err(|reason| ReinjectFailure::Owner(rx_owner::Error::Link(reason)))?;
        let (pool, mut memory) = self
            .bank(cookie.bank())
            .map_err(ReinjectFailure::Resource)?;
        packets
            .reinject(
                pool,
                queue,
                live,
                ring,
                pending,
                |pool, link, io, slot, wire| {
                    memory
                        .replace_entries(pool, link, &wire.entries)
                        .map_err(ReinjectWrite::Link)?;
                    io.write(slot, 0, &wire.entrance)
                        .map_err(ReinjectWrite::Ring)
                },
            )
            .map_err(ReinjectFailure::Owner)
    }

    /// Invalidate the native bank inventory after the group DMA fence.
    /// Armed allocations remain with the platform until resource release.
    pub fn retire(&mut self, proof: &Quiesced) -> Result {
        self.initialized.retire(proof).map_err(|_| EINVAL)
    }

    /// Bind one bank to its original coherent allocation, alongside its
    /// exclusive ownership state. Neither can be rebound independently.
    pub fn bank(
        &mut self,
        bank: u8,
    ) -> Result<(
        &mut wireless_ath12k::rx_link::Pool<LinkSlots>,
        wireless_ath12k::rx_link::BankMemory<BankWords<'_>>,
    )> {
        let allocation = self
            .allocations
            .get_mut(usize::from(bank) + 1)
            .and_then(Option::as_mut)
            .ok_or(EINVAL)?;
        let pool = self.initialized.pool_mut(bank).ok_or(EINVAL)?;
        let memory = wireless_ath12k::rx_link::BankMemory::new(
            pool,
            allocation.boot,
            allocation.region,
            BankWords(allocation),
        )
        .map_err(|_| EINVAL)?;
        Ok((pool, memory))
    }
}

#[derive(Debug)]
pub enum ReinjectFailure {
    Resource(Error),
    Owner(rx_owner::Error),
}

#[derive(Debug)]
pub enum ReinjectWrite {
    Link(rx_link::MemoryError<Error>),
    Ring(wireless_ath12k::ring_io::Error<Error>),
}

/// Checked word operations over a borrowed armed link bank. Only
/// BankMemory exposes the validated claim-based access path.
pub struct BankWords<'a>(&'a mut Armed);

impl wireless_ath12k::ring_io::Words for BankWords<'_> {
    type Error = Error;

    fn words(&self) -> u32 {
        self.0.region.bytes() / 4
    }

    fn read_word(&mut self, index: u32) -> Result<u32> {
        if index >= self.words() {
            return Err(EINVAL);
        }
        let index = usize::try_from(index).map_err(|_| EOVERFLOW)?;
        let allocation = &*self.0.allocation;
        kernel::dma_read!(allocation, index,).map(u32::from_le)
    }

    fn write_word(&mut self, index: u32, value: u32) -> Result {
        if index >= self.words() {
            return Err(EINVAL);
        }
        let index = usize::try_from(index).map_err(|_| EOVERFLOW)?;
        let allocation = &*self.0.allocation;
        kernel::dma_write!(allocation, index, = value.to_le())
    }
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
    rings: &[Option<Armed>; dp_lmac::RING_COUNT],
) -> core::result::Result<dp_lmac::Initialized, LmacInitFailure> {
    let boot = hardware.init().boot();
    if mapping.boot != boot
        || pointers.table.storage.boot != boot
        || pointers.table.storage.region != hardware.read_pointers()
        || pointers.table.retired.load(Ordering::Acquire)
        || !pointers.umac_claimed.load(Ordering::Acquire)
        || write_pointers.boot != boot
    {
        return Err(LmacInitFailure::Resource(EINVAL));
    }
    let memory = dp_lmac::Memory {
        rings: regions(rings, boot).map_err(LmacInitFailure::Resource)?,
        write_pointers: write_pointers.region,
    };
    let plan = dp_lmac::Plan::new(hardware, memory).map_err(LmacInitFailure::Setup)?;
    if pointers.lmac_claimed.swap(true, Ordering::AcqRel) {
        return Err(LmacInitFailure::Resource(EBUSY));
    }
    let pointer_words = plan.rings().each_ref().map(|ring| ring.remote);
    let mut io = DatapathInitializer {
        base: Initializer {
            mapping,
            allocations: Allocations::Slots(rings),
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
            self.pointers.table.storage.zero(region)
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

impl reo_lookup::Io for Initializer<'_> {
    fn write_entry(&mut self, region: DmaRegion, words: [u32; 2]) -> Result {
        if region.bytes() != 8 {
            return Err(EINVAL);
        }
        let allocation = self.allocations.find(region).ok_or(EINVAL)?;
        let word = allocation
            .region
            .word_range(region)
            .map_err(|_| EINVAL)?
            .start;
        let allocation = &*allocation.allocation;
        kernel::dma_write!(allocation, word, = words[0].to_le())?;
        kernel::dma_write!(allocation, word + 1, = words[1].to_le())
    }
}

impl dp_idle::Io for DatapathInitializer<'_> {
    fn write_entry(&mut self, region: DmaRegion, bytes: [u8; 8]) -> Result {
        let [a, b, c, d, e, f, g, h] = bytes;
        reo_lookup::Io::write_entry(
            &mut self.base,
            region,
            [
                u32::from_le_bytes([a, b, c, d]),
                u32::from_le_bytes([e, f, g, h]),
            ],
        )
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
        let words = parameters.geometry.words();
        let bytes = words.checked_mul(4).ok_or(EOVERFLOW)?;
        let region = parameters.ring.slice(0, bytes).map_err(|_| EINVAL)?;
        Self::new_region(input, boot, region, words)
    }

    fn new_region(
        input: &mut Option<Armed>,
        boot: BootIdentity,
        region: DmaRegion,
        words: u32,
    ) -> Result<Self> {
        let storage = input.as_ref().ok_or(EINVAL)?;
        if storage.boot != boot || region.bytes() != words.checked_mul(4).ok_or(EOVERFLOW)? {
            return Err(EINVAL);
        }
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

/// Shared coherent pointer storage, released only after the group fence
/// and the last worker reference. No CPU slices over DMA memory are exposed.
struct SharedPointerStorage {
    storage: Armed,
    retired: AtomicBool,
}

// SAFETY: shared access is restricted to checked coherent word pointers.
// The ring owner controls writes, with exactly one CPU writer per WRP slot;
// initialization writes only unclaimed slots. DMA accesses use kernel macros.
unsafe impl Sync for SharedPointerStorage {}

impl SharedPointerStorage {
    fn new(storage: Armed) -> Self {
        Self {
            storage,
            retired: AtomicBool::new(false),
        }
    }

    fn retire(&self, proof: &Quiesced) -> Result {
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

impl Drop for SharedPointerStorage {
    fn drop(&mut self) {
        if self.retired.load(Ordering::Acquire) {
            // SAFETY: matching group fence and final reference authorize release.
            unsafe { ManuallyDrop::drop(&mut self.storage.allocation) };
        }
    }
}

/// Hardware-updated pointer table. CPU writes are restricted to initial
/// setup of disjoint slots, before the corresponding workers are bound.
pub struct ReadPointers {
    table: SharedPointerStorage,
    umac_claimed: AtomicBool,
    idle_claimed: AtomicBool,
    umac_bound: AtomicBool,
    lmac_claimed: AtomicBool,
    lmac_bound: AtomicBool,
}

impl ReadPointers {
    pub fn share(input: &mut Option<Armed>, boot: BootIdentity) -> Result<Arc<Self>> {
        if input.as_ref().ok_or(EINVAL)?.boot != boot {
            return Err(EINVAL);
        }
        let arc = UniqueArc::new_uninit(GFP_KERNEL)?;
        let storage = input.take().ok_or(EINVAL)?;
        Ok(arc
            .write(Self {
                table: SharedPointerStorage::new(storage),
                umac_claimed: AtomicBool::new(false),
                idle_claimed: AtomicBool::new(false),
                umac_bound: AtomicBool::new(false),
                lmac_claimed: AtomicBool::new(false),
                lmac_bound: AtomicBool::new(false),
            })
            .into())
    }

    /// Authorize deferred release only in the group's resource-release phase.
    pub fn retire(&self, proof: &Quiesced) -> Result {
        self.table.retire(proof)
    }

    fn word(&self, boot: BootIdentity, region: DmaRegion) -> Result<NonNull<u32>> {
        self.table.word(boot, region)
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
pub fn ce_source(
    boot: BootIdentity,
    parameters: &srng_hw::Parameters,
    ring: &mut Option<Armed>,
    table: &Arc<ReadPointers>,
    mapping: &Mapping,
) -> Result<Source> {
    if !matches!(parameters.ring_id, 64..=79 | 81..=96) {
        return Err(EINVAL);
    }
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
pub fn ce_destination(
    boot: BootIdentity,
    parameters: &srng_hw::Parameters,
    ring: &mut Option<Armed>,
    table: &Arc<ReadPointers>,
    mapping: &Mapping,
) -> Result<Destination> {
    if !matches!(parameters.ring_id, 100..=115) {
        return Err(EINVAL);
    }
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
        .overlaps(table.table.storage.region)
    {
        return Err(EINVAL);
    }
    let pointer = Pointer::new(boot, parameters, table, mapping)?;
    let memory = DescriptorWords::new(ring, boot, parameters)?;
    Ok((memory, pointer))
}

/// Consume the one UMAC initialization witness and bind each actual DMA
/// ring to its sole cursor. Doorbells and RDP storage survive the inventory
/// through worker-owned mapping references.
pub struct UmacBindings<'a> {
    workers: dp_hw::Workers,
    read: Arc<ReadPointers>,
    mapping: &'a Mapping,
}

impl<'a> UmacBindings<'a> {
    pub fn new(
        initialized: &mut Option<dp_hw::Initialized>,
        read: &Arc<ReadPointers>,
        mapping: &'a Mapping,
    ) -> Result<Self> {
        let plan = initialized.as_ref().ok_or(EINVAL)?;
        let boot = plan.init().boot();
        if mapping.boot != boot
            || read.table.storage.boot != boot
            || read.table.storage.region != plan.read_pointers()
            || read.table.retired.load(Ordering::Acquire)
            || !read.umac_claimed.load(Ordering::Acquire)
        {
            return Err(EINVAL);
        }
        if read.umac_bound.swap(true, Ordering::AcqRel) {
            return Err(EBUSY);
        }
        Ok(Self {
            workers: dp_hw::Workers::new(initialized.take().ok_or(EINVAL)?),
            read: read.clone(),
            mapping,
        })
    }

    pub const fn initialized(&self) -> &dp_hw::Initialized {
        self.workers.initialized()
    }

    pub fn complete(&self) -> bool {
        self.workers.complete()
    }

    pub fn source(&mut self, role: dp_hw::Role, ring: &mut Option<Armed>) -> Result<Source> {
        let (geometry, memory, pointer) = self.parts(role, ring)?;
        let mut input = Some((memory, pointer));
        match Source::new(geometry, &mut input) {
            Ok(source) => Ok(source),
            Err(_) => {
                *ring = input.take().map(|(memory, _)| memory.into_storage());
                Err(EINVAL)
            }
        }
    }

    pub fn destination(
        &mut self,
        role: dp_hw::Role,
        ring: &mut Option<Armed>,
    ) -> Result<Destination> {
        let (geometry, memory, pointer) = self.parts(role, ring)?;
        let mut input = Some((memory, pointer));
        match Destination::new(geometry, &mut input) {
            Ok(destination) => Ok(destination),
            Err(_) => {
                *ring = input.take().map(|(memory, _)| memory.into_storage());
                Err(EINVAL)
            }
        }
    }

    fn parts<const DESTINATION: bool>(
        &mut self,
        role: dp_hw::Role,
        input: &mut Option<Armed>,
    ) -> Result<(
        wireless_ath12k::srng::Geometry,
        DescriptorWords,
        Pointer<DESTINATION>,
    )> {
        let allocation = input.as_ref().ok_or(EINVAL)?;
        let boot = allocation.boot;
        let region = allocation.region;
        let parameters = self
            .workers
            .candidate(boot, role, region)
            .map_err(|_| EINVAL)?;
        let (memory, pointer) = parts(boot, &parameters, input, &self.read, self.mapping)?;
        if self.workers.claim(boot, role, region).is_err() {
            *input = Some(memory.into_storage());
            return Err(EINVAL);
        }
        Ok((parameters.geometry, memory, pointer))
    }
}

/// One firmware-managed coherent head/tail pointer pair, with both tables
/// retained for the entire worker lifetime.
pub struct LmacPointer<const DESTINATION: bool> {
    remote: NonNull<u32>,
    host: NonNull<u32>,
    _read: Arc<ReadPointers>,
    _write: Arc<SharedPointerStorage>,
}

// SAFETY: checked pointers refer to retained coherent allocations. Exactly
// one worker claims each host slot; transfers do not create another writer.
unsafe impl<const DESTINATION: bool> Send for LmacPointer<DESTINATION> {}

unsafe extern "C" {
    fn wireless_redox_dma_publish_head(address: *mut u32, words: u32);
    fn wireless_redox_dma_publish_tail(address: *mut u32, words: u32);
}

impl<const DESTINATION: bool> wireless_ath12k::srng::RemoteIo for LmacPointer<DESTINATION> {
    fn read_remote(&mut self) -> u32 {
        // SAFETY: checked word in the retained hardware pointer table.
        u32::from_le(unsafe { wireless_redox_dma_read_once(self.remote.as_ptr()) })
    }

    fn acquire_remote(&mut self) {
        // SAFETY: architecture DMA read barrier.
        unsafe { wireless_redox_dma_rmb() };
    }
}

impl wireless_ath12k::srng::SourceIo for LmacPointer<false> {
    fn publish_head(&mut self, words: u32) {
        // SAFETY: exclusive host head slot. Helper performs dma_wmb and WRITE_ONCE.
        unsafe { wireless_redox_dma_publish_head(self.host.as_ptr(), words.to_le()) };
    }
}

impl wireless_ath12k::srng::DestinationIo for LmacPointer<true> {
    fn publish_tail(&mut self, words: u32) {
        // SAFETY: exclusive host tail slot. Helper performs dma_mb and WRITE_ONCE.
        unsafe { wireless_redox_dma_publish_tail(self.host.as_ptr(), words.to_le()) };
    }
}

pub type LmacSource = wireless_ath12k::ring_io::Source<DescriptorWords, LmacPointer<false>>;
pub type LmacDestination =
    wireless_ath12k::ring_io::Destination<DescriptorWords, LmacPointer<true>>;

/// Sole inventory of LMAC workers for an initialized device. A worker
/// binding consumes its original descriptor owner and may never be repeated
/// in this epoch. WRP release is deferred until the last worker leaves.
pub struct LmacBindings {
    workers: dp_lmac::Workers,
    read: Arc<ReadPointers>,
    write: Arc<SharedPointerStorage>,
}

impl LmacBindings {
    pub fn new(
        initialized: &mut Option<dp_lmac::Initialized>,
        read: &Arc<ReadPointers>,
        write: &mut Option<Armed>,
    ) -> Result<Self> {
        let plan = initialized.as_ref().ok_or(EINVAL)?;
        let wrp = write.as_ref().ok_or(EINVAL)?;
        let boot = plan.init().boot();
        if read.table.storage.boot != boot
            || wrp.boot != boot
            || read.table.storage.region != plan.read_pointers()
            || wrp.region != plan.write_pointers()
            || read.table.retired.load(Ordering::Acquire)
            || !read.lmac_claimed.load(Ordering::Acquire)
        {
            return Err(EINVAL);
        }
        let arc = UniqueArc::new_uninit(GFP_KERNEL)?;
        if read.lmac_bound.swap(true, Ordering::AcqRel) {
            return Err(EBUSY);
        }
        let workers = dp_lmac::Workers::new(initialized.take().ok_or(EINVAL)?);
        let write = arc
            .write(SharedPointerStorage::new(write.take().ok_or(EINVAL)?))
            .into();
        Ok(Self {
            workers,
            read: read.clone(),
            write,
        })
    }

    pub const fn initialized(&self) -> &dp_lmac::Initialized {
        self.workers.initialized()
    }

    pub fn complete(&self) -> bool {
        self.workers.complete()
    }

    pub fn retire(&self, proof: &Quiesced) -> Result {
        self.write.retire(proof)
    }

    pub fn source(&mut self, kind: dp_lmac::Kind, ring: &mut Option<Armed>) -> Result<LmacSource> {
        let (geometry, memory, pointer) = self.parts(kind, ring)?;
        let mut input = Some((memory, pointer));
        match LmacSource::new(geometry, &mut input) {
            Ok(source) => Ok(source),
            Err(_) => {
                *ring = input.take().map(|(memory, _)| memory.into_storage());
                Err(EINVAL)
            }
        }
    }

    pub fn destination(&mut self, ring: &mut Option<Armed>) -> Result<LmacDestination> {
        let (geometry, memory, pointer) = self.parts(dp_lmac::Kind::MonitorDestination, ring)?;
        let mut input = Some((memory, pointer));
        match LmacDestination::new(geometry, &mut input) {
            Ok(destination) => Ok(destination),
            Err(_) => {
                *ring = input.take().map(|(memory, _)| memory.into_storage());
                Err(EINVAL)
            }
        }
    }

    fn parts<const DESTINATION: bool>(
        &mut self,
        kind: dp_lmac::Kind,
        input: &mut Option<Armed>,
    ) -> Result<(
        wireless_ath12k::srng::Geometry,
        DescriptorWords,
        LmacPointer<DESTINATION>,
    )> {
        let allocation = input.as_ref().ok_or(EINVAL)?;
        let boot = allocation.boot;
        let region = allocation.region;
        if kind.source() == DESTINATION {
            return Err(EINVAL);
        }
        let ring = self
            .workers
            .candidate(boot, kind, region)
            .map_err(|_| EINVAL)?;
        let setup = ring.setup();
        let geometry = wireless_ath12k::srng::Geometry::new(
            u32::from(setup.geometry.entries().get()),
            u32::from(setup.geometry.entry_bytes()),
        )
        .map_err(|_| EINVAL)?;
        let pointer = LmacPointer {
            remote: self.read.word(boot, ring.remote)?,
            host: self.write.word(boot, ring.host)?,
            _read: self.read.clone(),
            _write: self.write.clone(),
        };
        let memory = DescriptorWords::new_region(input, boot, ring.memory, geometry.words())?;
        if self.workers.claim(boot, kind, region).is_err() {
            *input = Some(memory.into_storage());
            return Err(EINVAL);
        }
        Ok((geometry, memory, pointer))
    }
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
    require::<LmacSource>();
    require::<LmacDestination>();
    require::<IdleBanks>();
    require::<LookupStorage>();
    require::<super::streaming::DeviceRef>();
}
