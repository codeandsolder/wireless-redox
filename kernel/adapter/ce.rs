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
    device::{Bound, Device},
    dma::CoherentAllocation,
    io::{Io, IoRaw},
    prelude::*,
    sync::{Arc, UniqueArc},
};
use wireless_ath12k::{
    ce_hw::{self, DeviceSetup, Initialized, PIPE_COUNT},
    ce_owner::Identity,
    dp_hw, dp_idle, dp_lmac, dp_resources,
    mmio::{self, FixedWindows},
    platform_lifecycle::{GroupDrained, Quiesced},
    reo, reo_lookup, reo_peer, rx_link, rx_owner, rx_reinject,
    srng_hw::{self, DmaRegion, Register, Space},
    transport::BootIdentity,
    wmi_init,
};

use super::{mmio_region::MmioRegion, platform_irq};

#[path = "ce/ppe.rs"]
pub(super) mod ppe;
#[path = "ce/tx_monitor.rs"]
pub(super) mod tx_monitor;

unsafe extern "C" {
    fn wireless_redox_dma_wmb();
}

/// DMA storage which has not yet been advertised to hardware.
pub(crate) struct Prepared {
    boot: BootIdentity,
    region: DmaRegion,
    allocation: CoherentAllocation<u32>,
}

impl Prepared {
    pub(crate) fn allocate(device: &Device<Bound>, boot: BootIdentity, bytes: u32) -> Result<Self> {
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

    /// Prepare a command-only queue descriptor for the whole-cache
    /// diagnostic. It is not installed into any peer lookup or RX route.
    pub(super) fn cache_probe_queue(device: &Device<Bound>, boot: BootIdentity) -> Result<Self> {
        let tid = reo::Tid::new(0).ok_or(EINVAL)?;
        let initial = wireless_ath12k::reo_descriptor::Initial::unaggregated(tid);
        let memory = Self::allocate(device, boot, initial.bytes())?;
        if memory.region.address() == 0 || !memory.region.address().is_multiple_of(128) {
            return Err(EINVAL);
        }
        for (index, word) in initial.words().enumerate() {
            kernel::dma_write!(&memory.allocation, index, = word.to_le())?;
        }
        // SAFETY: publish initialized coherent words before any command
        // can expose the descriptor to the original REO engine.
        unsafe { wireless_redox_dma_wmb() };
        Ok(memory)
    }

    /// Arm only after all resource allocation/preflight has succeeded.
    /// The allocation can no longer be implicitly freed on a setup error.
    pub(crate) fn arm(self) -> Armed {
        Armed {
            boot: self.boot,
            region: self.region,
            allocation: ManuallyDrop::new(self.allocation),
        }
    }

    pub(crate) const fn region(&self) -> DmaRegion {
        self.region
    }
}

/// Storage which may already be visible to the device.
pub(crate) struct Armed {
    boot: BootIdentity,
    region: DmaRegion,
    allocation: ManuallyDrop<CoherentAllocation<u32>>,
}

impl Armed {
    pub(crate) const fn region(&self) -> DmaRegion {
        self.region
    }

    /// Call in the resource-release phase after draining all packet and
    /// command owners. A mismatched fence preserves the allocation.
    pub(crate) fn release(self, proof: &GroupDrained<'_>) -> core::result::Result<(), Self> {
        if !proof.quiesced().contains(self.boot) {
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

pub(super) fn release_slots(allocations: &mut [Option<Armed>], proof: &GroupDrained<'_>) -> Result {
    if allocations
        .iter()
        .flatten()
        .any(|allocation| !proof.quiesced().contains(allocation.boot))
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
struct PreparedSet<const N: usize>(KBox<[Option<Prepared>; N]>);

impl<const N: usize> PreparedSet<N> {
    fn allocate(device: &Device<Bound>, boot: BootIdentity, bytes: [u32; N]) -> Result<Self> {
        let mut slots = KBox::new([const { None }; N], GFP_KERNEL)?;
        for (slot, bytes) in slots.iter_mut().zip(bytes) {
            *slot = Some(Prepared::allocate(device, boot, bytes)?);
        }
        Ok(Self(slots))
    }

    fn regions(&self) -> impl Iterator<Item = DmaRegion> + '_ {
        self.0.iter().flatten().map(Prepared::region)
    }

    fn arm_into(mut self, output: &mut [Option<Armed>; N]) {
        for (input, output) in self.0.iter_mut().zip(output) {
            *output = input.take().map(Prepared::arm);
        }
    }
}

/// All profile-sized datapath coherent allocations and host link states.
/// CE has already established the one shared RDP table. Before arming,
/// dropping this inventory releases every allocation normally.
pub(crate) struct PreparedDatapath {
    init: wmi_init::Plan,
    umac: PreparedSet<{ dp_hw::RING_COUNT }>,
    lmac: PreparedSet<{ dp_lmac::RING_COUNT }>,
    write: Prepared,
    idle: PreparedSet<{ dp_resources::IDLE_ALLOCATIONS }>,
    link_slots: [Option<LinkSlots>; dp_idle::MAX_BANKS],
    lookup: PreparedSet<{ reo_lookup::TABLES }>,
    lookup_entries: LookupEntries,
    regions: KVec<DmaRegion>,
}

impl PreparedDatapath {
    #[inline(never)]
    pub(crate) fn allocate(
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
        let mut result = Self {
            init,
            umac,
            lmac,
            write,
            idle,
            link_slots,
            lookup,
            lookup_entries,
            regions: KVec::new(),
        };
        result.regions = result.validate(read.table.storage.region)?;
        Ok(result)
    }

    // One small scratch inventory in process context, rather than nested
    // iterator state and repeated copies of all allocation iterators.
    #[inline(never)]
    fn validate(&self, read: DmaRegion) -> Result<KVec<DmaRegion>> {
        let count = dp_hw::RING_COUNT
            + dp_lmac::RING_COUNT
            + 1
            + dp_resources::IDLE_ALLOCATIONS
            + reo_lookup::TABLES;
        let mut regions = KVec::with_capacity(count, GFP_KERNEL)?;
        for region in self.umac.regions() {
            regions.push(region, GFP_KERNEL)?;
        }
        for region in self.lmac.regions() {
            regions.push(region, GFP_KERNEL)?;
        }
        regions.push(self.write.region(), GFP_KERNEL)?;
        for region in self.idle.regions() {
            regions.push(region, GFP_KERNEL)?;
        }
        for region in self.lookup.regions() {
            regions.push(region, GFP_KERNEL)?;
        }
        for (index, region) in regions.iter().enumerate() {
            if region.overlaps(read) || regions[..index].iter().any(|other| other.overlaps(*region))
            {
                return Err(EINVAL);
            }
        }
        if self
            .idle
            .regions()
            .skip(1)
            .any(|region| !region.address().is_multiple_of(rx_link::BYTES as u64))
            || self
                .lookup
                .regions()
                .any(|region| region.address() == 0 || !region.address().is_multiple_of(256))
        {
            return Err(EINVAL);
        }
        Ok(regions)
    }
    /// The platform retains the returned inventory through partial setup
    /// failures. Moving individual slots into workers transfers ownership,
    /// never allocates a replacement coherent descriptor region.
    #[inline(never)]
    pub(crate) fn arm(self) -> Result<KBox<DatapathStorage>> {
        // Allocate every host owner before turning even the first DMA
        // allocation into an armed slot. No fallible work follows transfer.
        let mut output = DatapathStorage::allocate(self.init)?;
        let target: &mut DatapathStorage = &mut output;
        let idle = target.idle.as_mut().ok_or(EINVAL)?;
        let lookup = target.lookup.as_mut().ok_or(EINVAL)?;
        self.umac.arm_into(&mut target.umac);
        self.lmac.arm_into(&mut target.lmac);
        target.write = Some(self.write.arm());
        target.regions = self.regions;
        self.idle.arm_into(&mut idle.allocations);
        idle.slots = self.link_slots;
        self.lookup.arm_into(&mut lookup.allocations);
        lookup.entries = Some(self.lookup_entries);
        Ok(output)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum DatapathPhase {
    Prepared,
    Attempted,
    Initialized,
    Retired,
}

pub(crate) struct DatapathStorage {
    init: wmi_init::Plan,
    umac: [Option<Armed>; dp_hw::RING_COUNT],
    lmac: [Option<Armed>; dp_lmac::RING_COUNT],
    write: Option<Armed>,
    idle: Option<KBox<IdleStorage>>,
    lookup: Option<KBox<LookupStorage>>,
    regions: KVec<DmaRegion>,
    phase: DatapathPhase,
}

#[derive(Debug)]
pub(crate) enum DatapathFailure {
    Resource(Error),
    Umac(DatapathInitFailure),
    Lmac(LmacInitFailure),
    Idle(IdleInitFailure),
    Lookup(reo_lookup::Failure<Error>),
}

/// The idle owner is now independent of the setup stack. The UMAC and
/// LMAC witnesses transfer into their respective binding inventories.
pub(crate) struct DatapathHardware {
    pub umac: Option<dp_hw::Initialized>,
    pub lmac: Option<dp_lmac::Initialized>,
    pub idle: Option<KBox<IdleBanks>>,
    pub lookup: Option<KBox<LookupStorage>>,
}

impl DatapathHardware {
    pub(super) fn allocate() -> Result<KBox<Self>> {
        KBox::try_init(
            try_init!(Self {
                umac: None,
                lmac: None,
                idle: None,
                lookup: None
            }),
            GFP_KERNEL,
        )
    }

    /// Retire the original untransferred hardware owners after the group
    /// fence. Runtime workers retire any slots already moved to them.
    pub(super) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if let Some(idle) = &mut self.idle {
            idle.release(proof)?;
        }
        if let Some(lookup) = &mut self.lookup {
            lookup.release(proof)?;
        }
        self.idle = None;
        self.lookup = None;
        self.umac = None;
        self.lmac = None;
        Ok(())
    }
}

impl DatapathStorage {
    #[inline(never)]
    fn allocate(init: wmi_init::Plan) -> Result<KBox<Self>> {
        let idle = IdleStorage::allocate()?;
        let lookup = KBox::new(
            LookupStorage {
                boot: init.boot(),
                serials: reo_peer::Serials::new(init.boot()),
                allocations: [const { None }; reo_lookup::TABLES],
                entries: None,
                owner: None,
            },
            GFP_KERNEL,
        )?;
        KBox::try_init(
            try_init!(Self {
                init,
                umac: [const { None }; dp_hw::RING_COUNT],
                lmac: [const { None }; dp_lmac::RING_COUNT],
                write: None,
                idle: Some(idle),
                lookup: Some(lookup),
                regions: KVec::new(),
                phase: DatapathPhase::Prepared,
            }),
            GFP_KERNEL,
        )
    }

    /// Initialize once, retaining every armed slot on failure. The platform
    /// serializes this whole operation with firmware and device recovery.
    #[inline(never)]
    pub(crate) fn initialize(
        &mut self,
        output: &mut DatapathHardware,
        cmem: dp_hw::Cmem,
        device: u8,
        mapping: &Mapping,
        read: &ReadPointers,
        interrupts: &platform_irq::Armed,
    ) -> core::result::Result<(), DatapathFailure> {
        if self.phase != DatapathPhase::Prepared
            || output.umac.is_some()
            || output.lmac.is_some()
            || output.idle.is_some()
            || output.lookup.is_some()
        {
            return Err(DatapathFailure::Resource(EBUSY));
        }
        if usize::from(device) >= wireless_ath12k::platform_lifecycle::MAX_DEVICES
            || interrupts.boot() != self.init.boot()
            || interrupts.chip() != self.init.chip()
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
        self.initialize_umac(output, cmem, mapping, read, interrupts)?;
        let umac = output
            .umac
            .as_ref()
            .ok_or(DatapathFailure::Resource(EINVAL))?;
        output.lmac = Some(
            initialize_lmac(umac, mapping, read, write, &self.lmac)
                .map_err(DatapathFailure::Lmac)?,
        );
        self.lookup
            .as_mut()
            .ok_or(DatapathFailure::Resource(EINVAL))?
            .initialize(umac, mapping)
            .map_err(DatapathFailure::Lookup)?;
        self.initialize_idle(output, device, mapping, read)?;
        output.lookup = self.lookup.take();
        self.phase = DatapathPhase::Initialized;
        Ok(())
    }

    #[inline(never)]
    fn initialize_umac(
        &self,
        output: &mut DatapathHardware,
        cmem: dp_hw::Cmem,
        mapping: &Mapping,
        read: &ReadPointers,
        interrupts: &platform_irq::Armed,
    ) -> core::result::Result<(), DatapathFailure> {
        initialize_datapath(
            self.init,
            cmem,
            mapping,
            read,
            &self.umac,
            interrupts.routing().dp_messages(),
            &mut output.umac,
        )
        .map_err(DatapathFailure::Umac)
    }

    #[inline(never)]
    fn initialize_idle(
        &mut self,
        output: &mut DatapathHardware,
        device: u8,
        mapping: &Mapping,
        read: &ReadPointers,
    ) -> core::result::Result<(), DatapathFailure> {
        let umac = output
            .umac
            .as_ref()
            .ok_or(DatapathFailure::Resource(EINVAL))?;
        output.idle = Some(
            initialize_idle(umac, device, mapping, read, &mut self.idle)
                .map_err(DatapathFailure::Idle)?,
        );
        Ok(())
    }

    /// Original fixed DMA extents remain available after their owners move
    /// into the live workers. This is metadata only, not a second owner.
    pub(super) fn allocation_regions(&self) -> &[DmaRegion] {
        self.regions.as_slice()
    }

    pub(crate) fn umac_slot(&mut self, role: dp_hw::Role) -> Result<&mut Option<Armed>> {
        if self.phase != DatapathPhase::Initialized {
            return Err(EINVAL);
        }
        let index = dp_hw::RINGS
            .iter()
            .position(|spec| spec.role == role)
            .ok_or(EINVAL)?;
        self.umac.get_mut(index).ok_or(EINVAL)
    }

    pub(crate) fn lmac_slot(&mut self, kind: dp_lmac::Kind) -> Result<&mut Option<Armed>> {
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

    pub(crate) fn write_pointers(&mut self) -> Result<&mut Option<Armed>> {
        if self.phase != DatapathPhase::Initialized {
            return Err(EINVAL);
        }
        Ok(&mut self.write)
    }

    /// Release only leftover, unbound allocations in the group resource
    /// release phase. Successful worker bindings own their own storage.
    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.init.boot())
            || core::iter::chain(
                core::iter::chain(self.umac.iter(), &self.lmac),
                core::iter::once(&self.write),
            )
            .flatten()
            .any(|allocation| !proof.quiesced().contains(allocation.boot))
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
pub(crate) struct LookupEntries(KVVec<Option<reo_lookup::Entry>>);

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

/// CPU metadata for one contiguous peer REO allocation.
pub(crate) struct ReoSlots(KVVec<reo_peer::QueueSlot>);

impl AsRef<[reo_peer::QueueSlot]> for ReoSlots {
    fn as_ref(&self) -> &[reo_peer::QueueSlot] {
        self.0.as_slice()
    }
}

impl AsMut<[reo_peer::QueueSlot]> for ReoSlots {
    fn as_mut(&mut self) -> &mut [reo_peer::QueueSlot] {
        self.0.as_mut_slice()
    }
}

pub(crate) type ReoArena = reo_peer::Arena<Prepared, ReoSlots>;

/// Borrow the original arena's exposed coherent words without creating a
/// CPU slice or transferring its allocation ownership.
struct ReoWords<'a>(&'a Prepared);

impl wireless_ath12k::ring_io::Words for ReoWords<'_> {
    type Error = Error;

    fn words(&self) -> u32 {
        self.0.region.bytes() / 4
    }

    fn read_word(&mut self, index: u32) -> Result<u32> {
        if index >= self.words() {
            return Err(EINVAL);
        }
        let index = usize::try_from(index).map_err(|_| EOVERFLOW)?;
        kernel::dma_read!(&self.0.allocation, index,).map(u32::from_le)
    }

    fn write_word(&mut self, index: u32, value: u32) -> Result {
        if index >= self.words() {
            return Err(EINVAL);
        }
        let index = usize::try_from(index).map_err(|_| EOVERFLOW)?;
        kernel::dma_write!(&self.0.allocation, index, = value.to_le())
    }
}

/// The two coherent REO lookup tables and their boot-bound queue identities.
/// The platform serializes these operations with peer/queue admission.
pub(crate) struct LookupStorage {
    boot: BootIdentity,
    serials: reo_peer::Serials,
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
            allocations: &self.allocations,
        };
        self.owner
            .as_mut()
            .ok_or(Failure::State(reo_lookup::Error::State))?
            .initialize(&mut io)
    }

    pub(crate) fn owner(&self) -> Option<&reo_lookup::Owner<LookupEntries>> {
        self.owner.as_ref()
    }

    /// Allocate and initialize the whole peer arena in process context,
    /// before entering group peer serialization.
    pub(crate) fn prepare_peer_memory(
        &self,
        device: &Device<Bound>,
    ) -> Result<(Prepared, ReoSlots)> {
        let memory = Prepared::allocate(device, self.boot, reo_peer::BYTES)?;
        for (index, word) in reo_peer::words().enumerate() {
            kernel::dma_write!(&memory.allocation, index, = word.to_le())?;
        }
        let mut slots = KVVec::with_capacity(reo_peer::COUNT, GFP_KERNEL)?;
        for _ in 0..reo_peer::COUNT {
            slots.push(None, GFP_KERNEL)?;
        }
        Ok((memory, ReoSlots(slots)))
    }

    /// Bind the prepared allocation to the original mapped peer, with no
    /// allocation or sleeping access inside group ingress serialization.
    pub(crate) fn bind_peer(
        &mut self,
        peers: &wireless_ath12k::peer::Registry<'_>,
        link: wireless_ath12k::peer::LinkId,
        input: &mut Option<(Prepared, ReoSlots)>,
    ) -> Result<ReoArena> {
        let memory = &input.as_ref().ok_or(EINVAL)?.0;
        if memory.boot != self.boot {
            return Err(EINVAL);
        }
        reo_peer::Arena::new(peers, link, memory.region(), &mut self.serials, input)
            .map_err(|_| EINVAL)
    }

    pub(crate) fn install_peer(
        &mut self,
        peers: &wireless_ath12k::peer::Registry<'_>,
        arena: &mut ReoArena,
        mapping: &Mapping,
    ) -> Result<bool> {
        arena
            .install_next(peers, |queue| self.install(queue, mapping))
            .map_err(|_| EIO)
    }

    pub(crate) fn ready_peer(
        &self,
        peers: &wireless_ath12k::peer::Registry<'_>,
        arena: &ReoArena,
    ) -> Result {
        let lookup = self.owner.as_ref().ok_or(ENODEV)?;
        arena
            .ready(peers, |peer, tid| {
                lookup.reference(peer, tid).ok().flatten()
            })
            .map_err(|_| EBUSY)
    }

    pub(crate) fn validate_peer(
        &self,
        peers: &wireless_ath12k::peer::Registry<'_>,
        ready: reo_peer::Ready,
    ) -> Result {
        let lookup = self.owner.as_ref().ok_or(ENODEV)?;
        ready
            .validate(peers, |peer, tid| {
                lookup.reference(peer, tid).ok().flatten()
            })
            .map_err(|_| EBUSY)
    }

    /// Check the actual original LUT globals under the retained powered
    /// mapping; both group members must pass before any service resumes.
    #[inline(never)]
    pub(crate) fn verify_recovered(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        setup: wireless_ath12k::htt::umac_recovery::Setup,
        mapping: &Mapping,
    ) -> Result {
        if setup.boot() != self.boot
            || mapping.boot != self.boot
            || mapping.verify_fixed_windows()? != setup.route().chip()
        {
            return Err(EINVAL);
        }
        let owner = self.owner.as_ref().ok_or(ENODEV)?;
        let result =
            owner.verify_recovered(permit, setup, |register| mapping.read_register(register));
        if let Err(error) = result {
            pr_err!(
                "Wave7 retained REO lookup recovery boot={:?} error={:?}\n",
                self.boot,
                error
            );
            return Err(match error {
                reo_lookup::Failure::State(_) => EIO,
                reo_lookup::Failure::Io(error) => error,
            });
        }
        if mapping.verify_fixed_windows()? != setup.route().chip() {
            return Err(EINVAL);
        }
        Ok(())
    }

    /// Reset at most one original attached QoS descriptor. The lookup
    /// owner, actual coherent slot and arena allocation must agree.
    ///
    /// # Safety
    /// Both firmware producers and original host readers are excluded,
    /// old RX packet/link and REO command owners are joined, and the
    /// paired group retains the original device and all DMA mappings.
    #[inline(never)]
    pub(crate) unsafe fn restore_peer_next(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        peers: &wireless_ath12k::peer::Registry<'_>,
        arena: &mut ReoArena,
    ) -> Result<bool> {
        use kernel::time::{ClockSource, Monotonic};
        if permit.setup().boot() != self.boot || arena.peer().boot != self.boot {
            return Err(EINVAL);
        }
        if u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)? >= permit.deadline_ns() {
            return Err(ETIMEDOUT);
        }
        let lookup = self.owner.as_ref().ok_or(ENODEV)?;
        // SAFETY: this helper only executes the target's DMA read barrier.
        // The actual producers have been excluded by the paired owner.
        unsafe { wireless_redox_dma_rmb() };
        let advanced = arena
            .restore_next(
                permit,
                peers,
                |peer, tid| {
                    lookup
                        .recovery_reference(permit, peer, tid, |slot| {
                            let allocation = self
                                .allocations
                                .iter()
                                .flatten()
                                .find(|allocation| {
                                    allocation.boot == self.boot
                                        && allocation.region.word_range(slot).is_ok()
                                })
                                .ok_or(EINVAL)?;
                            let word = allocation
                                .region
                                .word_range(slot)
                                .map_err(|_| EINVAL)?
                                .start;
                            let allocation = &*allocation.allocation;
                            Ok([
                                u32::from_le(kernel::dma_read!(allocation, word,)?),
                                u32::from_le(kernel::dma_read!(allocation, word + 1,)?),
                            ])
                        })
                        .map_err(|error| match error {
                            reo_lookup::Failure::State(_) => EINVAL,
                            reo_lookup::Failure::Io(error) => error,
                        })
                },
                |memory, allocation, window| {
                    if memory.boot != self.boot || allocation.id().boot != self.boot {
                        return Err(EINVAL);
                    }
                    let region = DmaRegion::new(allocation.address(), allocation.bytes())
                        .map_err(|_| EINVAL)?;
                    let start = memory.region.word_range(region).map_err(|_| EINVAL)?.start;
                    wireless_ath12k::reo_descriptor::reset_qos(
                        &mut ReoWords(memory),
                        u32::try_from(start).map_err(|_| EOVERFLOW)?,
                        allocation.tid(),
                        window,
                    )
                    .map_err(|error| match error {
                        wireless_ath12k::reo_descriptor::ResetError::Layout => EINVAL,
                        wireless_ath12k::reo_descriptor::ResetError::Access(error) => error,
                    })?;
                    // SAFETY: the C helper executes only a DMA write barrier.
                    unsafe { wireless_redox_dma_wmb() };
                    Ok(())
                },
            )
            .map_err(|error| match error {
                reo_peer::Failure::State(_) => EINVAL,
                reo_peer::Failure::Backend(error) => error,
            })?;
        if u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)? >= permit.deadline_ns() {
            return Err(ETIMEDOUT);
        }
        Ok(advanced)
    }

    pub(crate) fn detach_peer(
        &mut self,
        arena: &mut ReoArena,
        now_ms: u64,
        mapping: &Mapping,
    ) -> Result<bool> {
        if mapping.boot != self.boot || arena.peer().boot != self.boot {
            return Err(EINVAL);
        }
        let lookup = self.owner.as_mut().ok_or(ENODEV)?;
        let mut io = Initializer {
            mapping,
            allocations: &self.allocations,
        };
        arena
            .detach_next(now_ms, |allocation| lookup.unlink(allocation, &mut io))
            .map_err(|_| EIO)
    }

    /// The caller retains the queue owner before publication. An I/O error
    /// closes this lookup and requires lifecycle recovery, not queue free.
    pub(crate) fn install<T>(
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
            allocations: &self.allocations,
        };
        self.owner
            .as_mut()
            .ok_or(Failure::State(reo_lookup::Error::State))?
            .install(queue, &mut io)
    }

    /// Prevent new queue users before detaching its exact lookup reference.
    /// A failed update leaves the queue in its previous retirement state.
    pub(crate) fn detach<T>(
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
                allocations: &self.allocations,
            };
            self.owner
                .as_mut()
                .ok_or(Failure::State(reo_lookup::Error::State))?
                .unlink(allocation, &mut io)
                .map(|_| ())
        })
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.boot) {
            return Err(EINVAL);
        }
        if let Some(owner) = &mut self.owner {
            owner.retire(proof.quiesced()).map_err(|_| EINVAL)?;
        }
        release_slots(&mut self.allocations, proof)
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

fn peer_observation_error(error: dp_hw::observation::Error<Error>) -> Error {
    match error {
        dp_hw::observation::Error::Read(srng_hw::ReadError::Access(error)) => error,
        dp_hw::observation::Error::Read(srng_hw::ReadError::Unavailable(_)) => EIO,
        dp_hw::observation::Error::Geometry(_) => EINVAL,
    }
}

/// Owned register mapping for one boot. Fixed hybrid windows remain
/// unchanged until all users have been stopped and joined.
pub(crate) struct Mapping {
    boot: BootIdentity,
    registers: Registers,
}

impl Mapping {
    pub(crate) fn direct(
        boot: BootIdentity,
        device: Arc<MmioRegion>,
        ce: Arc<MmioRegion>,
    ) -> Result<Self> {
        let extents = mmio::Direct {
            device_bytes: u32::try_from(device.io().maxsize()).map_err(|_| EOVERFLOW)?,
            ce_bytes: u32::try_from(ce.io().maxsize()).map_err(|_| EOVERFLOW)?,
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

    /// Configure and verify the fixed BAR windows once, before publishing
    /// any register access or DMA owner. The caller exclusively controls
    /// the device's selector and reset for this entire boot.
    pub(crate) fn hybrid(boot: BootIdentity, bar: Arc<MmioRegion>) -> Result<Self> {
        let bytes = u32::try_from(bar.io().maxsize()).map_err(|_| EOVERFLOW)?;
        {
            let mut access = mmio::Hybrid::new(CookieBar(&bar), bytes).map_err(|_| EINVAL)?;
            access.configure().map_err(|_| EIO)?;
        }
        let selector = bar.io().try_read32(mmio::SELECTOR as usize)?;
        let windows = FixedWindows::verify(bytes, selector).map_err(|_| EIO)?;
        Ok(Self {
            boot,
            registers: Registers::Hybrid { bar, windows },
        })
    }

    /// Read the fixed UMAC TQM reference and buffer resolution selector
    /// through this exact powered boot's original mapping. The runtime
    /// owner must serialize against power-down/reset; no new HIF owner or
    /// window selection is introduced. Use Linux boottime, in nanoseconds.
    pub(crate) fn sample_tqm_reference(
        &self,
        host: wireless_mac80211::clock_correlation::Domain,
    ) -> Result<wireless_ath12k::clock_telemetry::TqmReferenceRead> {
        use kernel::time::{BootTime, ClockSource};
        use wireless_mac80211::{clock_correlation::Class, telemetry::Stamp};
        if !matches!(host.class, Class::HostMonotonic(_)) || host.clock.hz.get() != 1_000_000_000 {
            return Err(EINVAL);
        }
        wireless_ath12k::clock_telemetry::TqmReferenceRead::read(
            self.boot,
            |register| {
                let (region, offset) = self.resolve(register)?;
                region.io().try_read32(offset)
            },
            || Stamp {
                clock: host.clock,
                // Linux CLOCK_BOOTTIME is nonnegative nanoseconds.
                ticks: BootTime::ktime_get() as u64,
            },
        )
    }

    fn verify_fixed_windows(&self) -> Result<ce_hw::Chip> {
        match &self.registers {
            Registers::Direct { .. } => Ok(ce_hw::Chip::Ipq5332),
            Registers::Hybrid { bar, .. } => {
                let bytes = u32::try_from(bar.io().maxsize()).map_err(|_| EOVERFLOW)?;
                let selector = bar.io().try_read32(mmio::SELECTOR as usize)?;
                FixedWindows::verify(bytes, selector).map_err(|_| EIO)?;
                Ok(ce_hw::Chip::Qcn6432)
            }
        }
    }

    fn read_register(&self, register: Register) -> Result<u32> {
        let (region, offset) = self.resolve(register)?;
        region.io().try_read32(offset)
    }

    fn write_register(&self, register: Register, value: u32) -> Result {
        let (region, offset) = self.resolve(register)?;
        region.io().try_write32(value, offset)
    }

    /// Read all physical CE engines without creating a new mapping.
    /// The caller must retain the original powered boot and serialize
    /// access against power/reset transitions. A fixed-window witness
    /// is not valid across a reset, so recheck the hybrid selector.
    pub(super) fn observe_ce(&self) -> Result<ce_hw::observation::Observation> {
        let chip = self.verify_fixed_windows()?;
        let observed = ce_hw::observation::Observation::read(self.boot, chip, |register| {
            self.read_register(register)
        })
        .map_err(|error| match error {
            ce_hw::observation::Error::Access(error) => error,
            ce_hw::observation::Error::Unavailable(_) => EIO,
        })?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Read the common UMAC inventory and WBM idle link list through
    /// the original powered fixed-window mapping.
    pub(super) fn observe_umac(&self) -> Result<dp_hw::observation::Observation> {
        self.verify_fixed_windows()?;
        let observed = dp_hw::observation::Observation::read(self.boot, |register| {
            self.read_register(register)
        })
        .map_err(|error| match error {
            dp_hw::observation::Error::Read(srng_hw::ReadError::Access(error)) => error,
            dp_hw::observation::Error::Read(srng_hw::ReadError::Unavailable(_)) => EIO,
            dp_hw::observation::Error::Geometry(_) => EINVAL,
        })?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Observe the ordinary common idle request and actual block signals.
    pub(super) fn observe_umac_idle(&self) -> Result<dp_hw::observation::IdleObservation> {
        self.verify_fixed_windows()?;
        let observed = dp_hw::observation::IdleObservation::read(self.boot, |register| {
            self.read_register(register)
        })
        .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Common idle controller plus separately bracketed WBM enable.
    pub(super) fn observe_umac_idle_trial(&self) -> Result<dp_hw::idle_trial::Sample> {
        self.verify_fixed_windows()?;
        let observed =
            dp_hw::idle_trial::Sample::read(self.boot, |register| self.read_register(register))
                .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// The only write admitted for the ordinary idle diagnostic. Preserve
    /// the original delays, masks and WBM state; never force an ACK or
    /// override a downstream request. The session has already retained the
    /// attempt before entering here.
    #[inline(never)]
    pub(super) fn change_umac_idle_request(
        &self,
        original: dp_hw::idle_trial::Baseline,
        asserted: bool,
        deadline: u64,
    ) -> Result {
        use kernel::time::{ClockSource, Monotonic};
        let sample = self.observe_umac_idle_trial()?;
        if !original.matches(sample, !asserted) || (asserted && sample.baseline() != Some(original))
        {
            return Err(EBUSY);
        }
        let register = dp_hw::idle_trial::REQUEST;
        if self.read_register(register)? != original.word(!asserted) {
            return Err(EBUSY);
        }
        let now = u64::try_from(Monotonic::ktime_get()).map_err(|_| EIO)?;
        if now >= deadline {
            return Err(ETIMEDOUT);
        }
        self.write_register(register, original.word(asserted))?;
        let observed = self.read_register(register)?;
        self.verify_fixed_windows()?;
        if observed != original.word(asserted) {
            return Err(EIO);
        }
        Ok(())
    }

    /// Read exact chip-specific REO, TQM and WBM idle diagnostics.
    pub(super) fn observe_umac_block_idle(
        &self,
    ) -> Result<dp_hw::observation::BlockIdleObservation> {
        let chip = self.verify_fixed_windows()?;
        let observed =
            dp_hw::observation::BlockIdleObservation::read(self.boot, chip, |register| {
                self.read_register(register)
            })
            .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Capture read-only context for a whole-cache command rejection.
    /// Both generated QCA5332/QCN6432 layouts define these exact words.
    /// Do not interpret undocumented state transitions or change a
    /// cache/debug register to obtain a successful status.
    #[inline(never)]
    pub(super) fn report_reo_cache_context(&self, phase: &str) -> Result {
        let chip = self.verify_fixed_windows()?;
        for offset in [
            0x00a3_8000,
            0x00a3_804c,
            0x00a3_8d48,
            0x00a3_8d74,
            0x00a3_8d78,
            0x00a3_8d7c,
            0x00a3_8d80,
            0x00a3_a000,
            0x00a3_a008,
            0x00a3_a01c,
            0x00a3_a030,
            0x00a3_a034,
            0x00a3_a038,
        ] {
            let value = self.read_register(Register {
                space: Space::Device,
                offset,
            });
            pr_info!(
                "Wave7 REO cache context: boot={:?} phase={} offset={:#x} value={:#x?}\n",
                self.boot,
                phase,
                offset,
                value
            );
        }
        if self.verify_fixed_windows()? != chip {
            return Err(EIO);
        }
        Ok(())
    }

    /// Sample whole-cache and address-resource REO blocks without changing them.
    pub(super) fn observe_reo_cache_block(&self) -> Result<dp_hw::observation::ReoCacheBlock> {
        self.verify_fixed_windows()?;
        let observed = dp_hw::observation::ReoCacheBlock::read(self.boot, |register| {
            self.read_register(register)
        })
        .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Sample firmware-owned WBM MLO rings through the original mapping.
    pub(super) fn observe_wbm(&self) -> Result<dp_hw::wbm::Observation> {
        self.verify_fixed_windows()?;
        let observed =
            dp_hw::wbm::Observation::read(self.boot, |register| self.read_register(register))
                .map_err(|error| match error {
                    dp_hw::observation::Error::Read(srng_hw::ReadError::Access(error)) => error,
                    dp_hw::observation::Error::Read(srng_hw::ReadError::Unavailable(_)) => EIO,
                    dp_hw::observation::Error::Geometry(_) => EINVAL,
                })?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Read the original powered parser cache controls through the same
    /// verified fixed windows as the retained WBM rings.
    pub(super) fn observe_parser_cache(&self) -> Result<dp_hw::wbm::ParserCache> {
        self.verify_fixed_windows()?;
        let observed =
            dp_hw::wbm::ParserCache::read(self.boot, |register| self.read_register(register))
                .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// The mode-20 ordinary cache-1 flush only. Require the exact
    /// original baseline, preserve cache-2 disable, never force a
    /// response. The retained paired session records the attempt
    /// before entering this method.
    pub(super) fn request_parser_cache(&self) -> Result {
        if !self.observe_parser_cache()?.baseline() {
            return Err(EBUSY);
        }
        let register = Register {
            space: wireless_ath12k::srng_hw::Space::Device,
            offset: 0x00a3_4074,
        };
        if self.read_register(register)? != 4 {
            return Err(EBUSY);
        }
        self.write_register(register, 5)?;
        let observed = self.read_register(register)?;
        self.verify_fixed_windows()?;
        if !matches!(observed, 4 | 5) {
            return Err(EIO);
        }
        Ok(())
    }

    /// Sample MLO endpoint occupancy and gate state in the original mapping.
    pub(super) fn observe_wbm_progress(&self) -> Result<dp_hw::wbm::Progress> {
        self.verify_fixed_windows()?;
        let observed =
            dp_hw::wbm::Progress::read(self.boot, |register| self.read_register(register))
                .map_err(|error| match error {
                    dp_hw::observation::Error::Read(srng_hw::ReadError::Access(error)) => error,
                    dp_hw::observation::Error::Read(srng_hw::ReadError::Unavailable(_)) => EIO,
                    dp_hw::observation::Error::Geometry(_) => EINVAL,
                })?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Read the original firmware-owned TQM peer rings.
    pub(super) fn observe_tqm(&self) -> Result<dp_hw::peer::Inventory<4>> {
        let chip = self.verify_fixed_windows()?;
        let observed = dp_hw::peer::Inventory::read_tqm(self.boot, chip, |register| {
            self.read_register(register)
        })
        .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Observe the firmware-established TQM prefetch gate through host MMIO.
    pub(super) fn observe_tqm_prefetch(&self) -> Result<dp_hw::tqm::Observation> {
        let chip = self.verify_fixed_windows()?;
        let observed =
            dp_hw::tqm::Observation::read(self.boot, chip, |register| self.read_register(register))
                .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Read the cache-flush experiment registers without issuing any request.
    pub(super) fn observe_tqm_cache(&self) -> Result<dp_hw::tqm::CacheObservation> {
        let chip = self.verify_fixed_windows()?;
        let observed = dp_hw::tqm::CacheObservation::read(self.boot, chip, |register| {
            self.read_register(register)
        })
        .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Observe original peer gates and consumer fetch status under the
    /// same qualified fixed-window mapping, without RXDMA host access.
    pub(super) fn observe_peer_mlo_admission(
        &self,
        family: wireless_ath12k::qmi::diagnostic::PeerMlo,
    ) -> Result<(
        dp_hw::peer::admission::HostSample,
        dp_hw::peer::admission::fetch::PrefetchSample,
    )> {
        use dp_hw::peer::admission::{HostSample, fetch::PrefetchSample};
        let chip = self.verify_fixed_windows()?;
        let observed = HostSample::read(self.boot, chip, family, |register| {
            self.read_register(register)
        })
        .map_err(peer_observation_error)?;
        let prefetch = PrefetchSample::read_host(self.boot, chip, family, |register| {
            self.read_register(register)
        })
        .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok((observed, prefetch))
    }

    /// Read the original firmware-owned REO MLO inputs.
    pub(super) fn observe_reo_inputs(&self) -> Result<dp_hw::peer::Inventory<2>> {
        self.verify_fixed_windows()?;
        let observed =
            dp_hw::peer::Inventory::read_reo(self.boot, |register| self.read_register(register))
                .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    pub(super) fn observe_general_stop(&self) -> Result<dp_hw::general_stop::Sample> {
        self.verify_fixed_windows()?;
        let sample =
            dp_hw::general_stop::Sample::read(self.boot, |register| self.read_register(register))
                .map_err(peer_observation_error)?;
        self.verify_fixed_windows()?;
        Ok(sample)
    }

    pub(super) fn clear_general_stop(
        &self,
        gate: dp_hw::general_stop::Gate,
        expected: u32,
    ) -> Result<u32> {
        self.verify_fixed_windows()?;
        let register = gate.register();
        if self.read_register(register)? != expected {
            return Err(EBUSY);
        }
        self.write_register(register, expected & !gate.mask())?;
        let actual = self.read_register(register)?;
        self.verify_fixed_windows()?;
        Ok(actual)
    }

    /// Clear a previously sampled MLO request through the retained fixed
    /// mapping. The caller holds the powered group transition locks.
    pub(super) fn clear_mlo_bits(
        &self,
        register: Register,
        mask: u32,
        expected: u32,
    ) -> Result<u32> {
        self.verify_fixed_windows()?;
        let word = self.read_register(register)?;
        if matches!(word, u32::MAX | 0xdead_c0de) {
            return Err(EIO);
        }
        if word & mask != expected {
            return Err(EBUSY);
        }
        self.write_register(register, word & !mask)?;
        let observed = self.read_register(register)?;
        self.verify_fixed_windows()?;
        Ok(observed)
    }

    /// Validate the original post-OFF inventory before either member writes.
    pub(super) fn prepare_ce_after_off(&self, session: &mut ce_hw::halt::Session) -> Result {
        self.with_ce_halt(session, |session, io| session.prepare_after_off(io))
    }

    /// Powered host-side halt, with original firmware OFF and host joins
    /// established by the recovery caller. Never an allocation-release proof.
    pub(super) fn halt_ce_after_off(&self, session: &mut ce_hw::halt::Session) -> Result {
        self.with_ce_halt(session, |session, io| session.after_off(io))
    }

    /// Recheck the retained powered CE requests without writing hardware.
    pub(super) fn verify_ce_held(&self, session: &mut ce_hw::halt::Session) -> Result {
        self.with_ce_halt(session, |session, io| session.verify_held(io))
    }

    /// Preflight original common UMAC host rings while their producers are joined.
    pub(super) fn prepare_host_ring_stop<const N: usize>(
        &self,
        stop: &mut dp_hw::HostRingStop<N>,
    ) -> Result {
        self.with_host_ring_stop(stop.boot(), |io| stop.prepare(io))
    }

    /// Hold only the original local common UMAC host rings disabled and idle.
    pub(super) fn halt_host_rings<const N: usize>(&self, stop: &dp_hw::HostRingStop<N>) -> Result {
        self.with_host_ring_stop(stop.boot(), |io| stop.stop(io))
    }

    /// Recheck original local stops after peer operations.
    pub(super) fn verify_host_rings_held<const N: usize>(
        &self,
        stop: &dp_hw::HostRingStop<N>,
    ) -> Result {
        self.with_host_ring_stop(stop.boot(), |io| stop.verify_held(io))
    }

    fn with_host_ring_stop(
        &self,
        boot: BootIdentity,
        operation: impl FnOnce(
            &mut PoweredRegisterIo<'_>,
        ) -> core::result::Result<(), srng_hw::stop::Error<Error>>,
    ) -> Result {
        use srng_hw::{ReadError, stop::Error as StopError};
        self.verify_fixed_windows()?;
        if boot != self.boot {
            return Err(EINVAL);
        }
        operation(&mut PoweredRegisterIo(self)).map_err(|error| match error {
            StopError::Read(ReadError::Access(error)) | StopError::Write(error) => error,
            StopError::Foreign | StopError::Geometry | StopError::NotPrepared => EINVAL,
            StopError::Busy => EBUSY,
            StopError::Timeout => ETIMEDOUT,
            _ => EIO,
        })?;
        self.verify_fixed_windows()?;
        Ok(())
    }

    /// Execute an aggregate TCL phase through the original powered mapping.
    pub(super) fn with_tcl_halt(
        &self,
        session: &mut dp_hw::tcl_halt::Session,
        operation: impl FnOnce(
            &mut dp_hw::tcl_halt::Session,
            &mut PoweredRegisterIo<'_>,
        ) -> core::result::Result<(), dp_hw::tcl_halt::Error<Error>>,
    ) -> Result {
        use dp_hw::tcl_halt::Error as TclError;
        use srng_hw::ReadError;
        let chip = self.verify_fixed_windows()?;
        if session.boot() != self.boot || session.chip() != chip {
            return Err(EINVAL);
        }
        operation(session, &mut PoweredRegisterIo(self)).map_err(|error| match error {
            TclError::Read(ReadError::Access(error)) | TclError::Write(error) => error,
            TclError::Foreign | TclError::NotPrepared => EINVAL,
            TclError::Busy => EBUSY,
            TclError::Timeout => ETIMEDOUT,
            _ => EIO,
        })?;
        self.verify_fixed_windows()?;
        Ok(())
    }

    /// Execute a receive-gate phase against the original powered mapping.
    pub(super) fn with_rx_gate(
        &self,
        session: &mut dp_hw::rx_gate::Session,
        operation: impl FnOnce(
            &mut dp_hw::rx_gate::Session,
            &mut PoweredRegisterIo<'_>,
        ) -> core::result::Result<(), dp_hw::rx_gate::Error<Error>>,
    ) -> Result {
        use dp_hw::rx_gate::Error as GateError;
        use srng_hw::ReadError;
        let chip = self.verify_fixed_windows()?;
        if session.boot() != self.boot || session.chip() != chip {
            return Err(EINVAL);
        }
        operation(session, &mut PoweredRegisterIo(self)).map_err(|error| match error {
            GateError::Read(ReadError::Access(error)) | GateError::Write(error) => error,
            GateError::Foreign | GateError::Geometry(_) | GateError::Order(_) => EINVAL,
            GateError::Busy(_) => EBUSY,
            GateError::Timeout(_) => ETIMEDOUT,
            _ => EIO,
        })?;
        self.verify_fixed_windows()?;
        Ok(())
    }

    fn with_ce_halt(
        &self,
        session: &mut ce_hw::halt::Session,
        operation: impl FnOnce(
            &mut ce_hw::halt::Session,
            &mut PoweredRegisterIo<'_>,
        ) -> core::result::Result<(), ce_hw::halt::Error<Error>>,
    ) -> Result {
        use ce_hw::{halt, observation};
        let chip = self.verify_fixed_windows()?;
        if session.boot() != self.boot || session.chip() != chip {
            return Err(EINVAL);
        }
        operation(session, &mut PoweredRegisterIo(self)).map_err(|error| match error {
            halt::Error::Observe(observation::Error::Access(error)) | halt::Error::Write(error) => {
                error
            }
            halt::Error::FirmwareActive(_) => EBUSY,
            halt::Error::Foreign => EINVAL,
            halt::Error::Timeout(_) => ETIMEDOUT,
            _ => EIO,
        })?;
        self.verify_fixed_windows()?;
        Ok(())
    }

    /// Sample only the original host CE ring's MMIO pointers and its
    /// corresponding coherent remote-pointer word. Never refresh a
    /// software cursor or read a descriptor owned by hardware.
    ///
    /// Caller holds the original powered resource and pipe owner locks.
    pub(super) fn observe_ce_ring(
        &self,
        identity: Identity,
        kind: ce_hw::Kind,
        table: &ReadPointers,
    ) -> Result<(srng_hw::Readback, u32)> {
        if self.boot != identity.boot {
            return Err(EINVAL);
        }
        let chip = self.verify_fixed_windows()?;
        let location = ce_hw::RingLocation::new(chip, identity.pipe, kind).map_err(|_| EINVAL)?;
        let registers = location
            .registers
            .readback(|register| self.read_register(register))
            .map_err(|error| match error {
                srng_hw::ReadError::Access(error) => error,
                srng_hw::ReadError::Unavailable(_) => EIO,
            })?;
        let coherent = table.observe_word(identity.boot, location.ring_id)?;
        self.verify_fixed_windows()?;
        Ok((registers, coherent))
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

pub(super) struct PoweredRegisterIo<'a>(&'a Mapping);

impl srng_hw::stop::Io for PoweredRegisterIo<'_> {
    type Error = Error;

    fn boot(&self) -> BootIdentity {
        self.0.boot
    }

    fn read(&mut self, register: Register) -> Result<u32> {
        self.0.read_register(register)
    }

    fn write(&mut self, register: Register, value: u32) -> Result {
        self.0.write_register(register, value)
    }

    fn wait(&mut self, micros: u32) {
        kernel::time::delay::fsleep(kernel::time::Delta::from_micros(i64::from(micros)));
    }
}

/// Checked access to the already mapped hybrid BAR. Static CE/UMAC
/// users may continue accessing their fixed windows; the mutable Mapping
/// borrow excludes other dynamic-selector users during group setup.
pub(super) struct CookieBar<'a>(&'a MmioRegion);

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

pub(super) enum CookieCmem<'a> {
    Direct(&'a MmioRegion),
    Hybrid(mmio::Hybrid<CookieBar<'a>>),
}

impl<'a> CookieCmem<'a> {
    pub(super) fn new(mapping: &'a mut Mapping, cmem: dp_hw::Cmem) -> Result<Self> {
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
                    extents.resolve_cmem(offset).map_err(|_| EINVAL)?;
                }
                Ok(Self::Direct(device))
            }
            Registers::Hybrid { bar, .. } => {
                for offset in (base..=last).step_by(4) {
                    mmio::hybrid_cmem(offset).map_err(|_| EINVAL)?;
                }
                let bytes = u32::try_from(bar.io().maxsize()).map_err(|_| EOVERFLOW)?;
                let access = mmio::Hybrid::attach(CookieBar(bar), bytes).map_err(|_| EIO)?;
                Ok(Self::Hybrid(access))
            }
        }
    }

    pub(super) fn write(&mut self, address: u32, word: u32) -> Result {
        match self {
            Self::Direct(region) => region.io().try_write32(word, address as usize),
            Self::Hybrid(bar) => bar.write_cmem(address, word).map_err(|_| EIO),
        }
    }
}

struct Initializer<'a> {
    mapping: &'a Mapping,
    allocations: &'a [Option<Armed>],
}

impl Initializer<'_> {
    fn allocation(&self, region: DmaRegion) -> Result<&Armed> {
        self.allocations
            .iter()
            .flatten()
            .find(|allocation| allocation.region.word_range(region).is_ok())
            .ok_or(EINVAL)
    }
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
        self.mapping.write_register(register, value)
    }

    fn read32(&mut self, register: Register) -> Result<u32> {
        self.mapping.read_register(register)
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result {
        self.allocation(region)?.zero(region)
    }

    fn publish_dma(&mut self) -> Result {
        // SAFETY: the C helper executes only the target's DMA write
        // barrier, without dereferencing any pointers.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) enum InitFailure {
    Resource(Error),
    Setup(ce_hw::InitError<Error>),
}

/// Validate real backing storage and run the complete CE setup.
/// The returned device borrows only the output witnesses; all allocations
/// stay with the platform, on success and on partial hardware failure.
pub(crate) fn initialize<'out>(
    setup: &DeviceSetup,
    interrupts: &platform_irq::Armed,
    mapping: &Mapping,
    allocations: &[Option<Armed>],
    output: &'out mut [Option<Initialized>; PIPE_COUNT],
) -> core::result::Result<ce_hw::Device<'out>, InitFailure> {
    if mapping.boot != setup.boot
        || interrupts.boot() != setup.boot
        || interrupts.chip() != setup.chip
        || interrupts.routing().ce_messages() != &setup.msi
    {
        return Err(InitFailure::Resource(EINVAL));
    }
    for (index, allocation) in allocations.iter().flatten().enumerate() {
        if allocation.boot != setup.boot
            || allocations
                .iter()
                .flatten()
                .take(index)
                .any(|previous| previous.region.overlaps(allocation.region))
        {
            return Err(InitFailure::Resource(EINVAL));
        }
    }
    let regions = core::iter::chain(
        core::iter::once(setup.read_pointers),
        setup.memory.iter().flat_map(|memory| {
            [memory.source, memory.destination, memory.status]
                .into_iter()
                .flatten()
        }),
    );
    for region in regions {
        if !allocations
            .iter()
            .flatten()
            .any(|allocation| allocation.region.word_range(region).is_ok())
        {
            return Err(InitFailure::Resource(EINVAL));
        }
    }
    let plan = ce_hw::DevicePlan::new(setup).map_err(|error| InitFailure::Setup(error.into()))?;
    let mut io = Initializer {
        mapping,
        allocations: allocations,
    };
    plan.initialize(&mut io, output).map_err(InitFailure::Setup)
}

#[derive(Debug)]
pub(crate) enum DatapathInitFailure {
    Resource(Error),
    Setup(dp_hw::Error),
    Io(dp_hw::InitError<Error>),
}

// Keep geometry expansion outside the hardware publication frame.
#[inline(never)]
fn plan_datapath(
    init: wmi_init::Plan,
    cmem: dp_hw::Cmem,
    pointers: &ReadPointers,
    rings: &[Option<Armed>; dp_hw::RING_COUNT],
    msi: Option<&dp_hw::MsiVectors>,
) -> core::result::Result<dp_hw::Plan, DatapathInitFailure> {
    let boot = init.boot();
    let memory = dp_hw::Memory {
        rings: regions(rings, boot).map_err(DatapathInitFailure::Resource)?,
        read_pointers: pointers.table.storage.region,
        msi: msi.copied(),
    };
    dp_hw::Plan::new(init, cmem, &memory).map_err(DatapathInitFailure::Setup)
}

/// The shared RDP table has already moved into the HIF's Arc. Use its
/// disjoint UMAC pointer slots rather than allocating another RDP table.
/// On partial initialization all armed ring storage remains with the
/// platform, and the per-boot claim is never reused. The caller serializes
/// this operation with the boot lifecycle and device reset.
fn initialize_datapath(
    init: wmi_init::Plan,
    cmem: dp_hw::Cmem,
    mapping: &Mapping,
    pointers: &ReadPointers,
    rings: &[Option<Armed>; dp_hw::RING_COUNT],
    msi: Option<&dp_hw::MsiVectors>,
    output: &mut Option<dp_hw::Initialized>,
) -> core::result::Result<(), DatapathInitFailure> {
    let boot = init.boot();
    if mapping.boot != boot
        || pointers.table.storage.boot != boot
        || pointers.table.retired.load(Ordering::Acquire)
    {
        return Err(DatapathInitFailure::Resource(EINVAL));
    }
    let plan = plan_datapath(init, cmem, pointers, rings, msi)?;
    if pointers.umac_claimed.swap(true, Ordering::AcqRel) {
        return Err(DatapathInitFailure::Resource(EBUSY));
    }
    publish_datapath(plan, mapping, pointers, rings, output)
}

#[inline(never)]
fn publish_datapath(
    plan: dp_hw::Plan,
    mapping: &Mapping,
    pointers: &ReadPointers,
    rings: &[Option<Armed>; dp_hw::RING_COUNT],
    output: &mut Option<dp_hw::Initialized>,
) -> core::result::Result<(), DatapathInitFailure> {
    let pointer_words = plan.pointer_words().map_err(DatapathInitFailure::Setup)?;
    let mut io = DatapathInitializer {
        base: Initializer {
            mapping,
            allocations: rings,
        },
        pointers,
        pointer_words: &pointer_words,
        write_pointers: None,
    };
    plan.initialize(&mut io, output)
        .map_err(DatapathInitFailure::Io)
}

#[derive(Debug)]
pub(crate) enum IdleInitFailure {
    Resource(Error),
    Setup(dp_idle::Error),
    Io(dp_idle::InitError<Error>),
}

/// Owned, allocated link-state storage; independent of the setup stack.
pub(crate) struct LinkSlots(KVec<rx_link::State>);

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
pub(crate) struct IdleStorage {
    allocations: [Option<Armed>; dp_resources::IDLE_ALLOCATIONS],
    slots: [Option<LinkSlots>; dp_idle::MAX_BANKS],
    prepared: Option<dp_idle::Prepared<LinkSlots>>,
}

impl IdleStorage {
    #[inline(never)]
    fn allocate() -> Result<KBox<Self>> {
        KBox::try_init(
            try_init!(Self {
                allocations: [const { None }; dp_resources::IDLE_ALLOCATIONS],
                slots: [const { None }; dp_idle::MAX_BANKS],
                prepared: None,
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if let Some(prepared) = &mut self.prepared {
            prepared.retire(proof.quiesced()).map_err(|_| EINVAL)?;
        }
        release_slots(&mut self.allocations, proof)
    }
}

// Retain the completed ownership preparation before publishing the idle ring.
#[inline(never)]
fn prepare_idle(
    hardware: &dp_hw::Initialized,
    device: u8,
    pointers: &ReadPointers,
    storage: &mut IdleStorage,
) -> core::result::Result<(), IdleInitFailure> {
    let boot = hardware.init().boot();
    let [ring, first, second] =
        regions(&storage.allocations, boot).map_err(IdleInitFailure::Resource)?;
    let plan = dp_idle::Plan::new(hardware, device, ring, &[first, second])
        .map_err(IdleInitFailure::Setup)?;
    if pointers.idle_claimed.swap(true, Ordering::AcqRel) {
        return Err(IdleInitFailure::Resource(EBUSY));
    }
    plan.prepare(&mut storage.slots, &mut storage.prepared)
        .map_err(IdleInitFailure::Setup)
}

/// Publish the hardware idle list and transfer its actual allocations and
/// state into a worker-owned object. Failure leaves input armed and intact.
#[inline(never)]
pub(crate) fn initialize_idle(
    hardware: &dp_hw::Initialized,
    device: u8,
    mapping: &Mapping,
    pointers: &ReadPointers,
    input: &mut Option<KBox<IdleStorage>>,
) -> core::result::Result<KBox<IdleBanks>, IdleInitFailure> {
    let boot = hardware.init().boot();
    let storage = input
        .as_deref_mut()
        .ok_or(IdleInitFailure::Resource(EINVAL))?;
    if mapping.boot != boot
        || pointers.table.storage.boot != boot
        || pointers.table.storage.region != hardware.read_pointers()
        || pointers.table.retired.load(Ordering::Acquire)
        || !pointers.umac_claimed.load(Ordering::Acquire)
        || storage.prepared.is_some()
    {
        return Err(IdleInitFailure::Resource(EINVAL));
    }
    // Both allocations precede hardware publication. Keep the large bank
    // inventory separate so moving the small platform owner never copies it.
    let owner = KBox::<IdleBanks>::new_uninit(GFP_KERNEL)
        .map_err(|error| IdleInitFailure::Resource(error.into()))?;
    let banks = KBox::<dp_idle::Initialized<LinkSlots>>::new_uninit(GFP_KERNEL)
        .map_err(|error| IdleInitFailure::Resource(error.into()))?;
    prepare_idle(hardware, device, pointers, storage)?;
    let pointer_words = [storage
        .prepared
        .as_ref()
        .ok_or(IdleInitFailure::Resource(EINVAL))?
        .parameters()
        .remote];
    let mut io = DatapathInitializer {
        base: Initializer {
            mapping,
            allocations: &storage.allocations,
        },
        pointers,
        pointer_words: &pointer_words,
        write_pointers: None,
    };
    let initialized = banks.write(
        storage
            .prepared
            .as_mut()
            .ok_or(IdleInitFailure::Resource(EINVAL))?
            .initialize(&mut io)
            .map_err(IdleInitFailure::Io)?,
    );
    let allocations = core::mem::take(&mut storage.allocations);
    *input = None;
    Ok(owner.write(IdleBanks {
        initialized,
        allocations,
    }))
}

/// Real link bank owner, movable into a long-lived worker.
pub(crate) struct IdleBanks {
    initialized: KBox<dp_idle::Initialized<LinkSlots>>,
    allocations: [Option<Armed>; dp_resources::IDLE_ALLOCATIONS],
}

impl IdleBanks {
    pub(crate) fn initialized(&self) -> &dp_idle::Initialized<LinkSlots> {
        &self.initialized
    }

    /// Disable the retained idle-list ring under the original paired
    /// post-reset-start permit, with both host datapath services joined.
    #[inline(never)]
    pub(crate) fn disable_for_recovery(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        mapping: &Mapping,
        pointers: &ReadPointers,
    ) -> core::result::Result<u64, srng_hw::restore::Error<Error>> {
        if mapping
            .verify_fixed_windows()
            .map_err(srng_hw::restore::Error::Access)?
            != permit.setup().route().chip()
        {
            return Err(srng_hw::restore::Error::Authority);
        }
        let remote = self.initialized.parameters().remote;
        let mut io = Self::recovery_io(
            &self.allocations,
            mapping,
            pointers,
            &remote,
            self.initialized.boot(),
        )?;
        self.initialized.disable_for_recovery(permit, &mut io)
    }

    /// Rebuild the existing banks and idle list; no allocation or new
    /// cookie namespace. Host claims remain in their original owner.
    #[inline(never)]
    pub(crate) fn restore_for_recovery(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        mapping: &Mapping,
        pointers: &ReadPointers,
    ) -> core::result::Result<srng_hw::restore::Progress, srng_hw::restore::Error<Error>> {
        if mapping
            .verify_fixed_windows()
            .map_err(srng_hw::restore::Error::Access)?
            != permit.setup().route().chip()
        {
            return Err(srng_hw::restore::Error::Authority);
        }
        let remote = self.initialized.parameters().remote;
        let mut io = Self::recovery_io(
            &self.allocations,
            mapping,
            pointers,
            &remote,
            self.initialized.boot(),
        )?;
        let progress = self
            .initialized
            .restore_for_recovery(permit, group_ready_ns, &mut io)?;
        if mapping
            .verify_fixed_windows()
            .map_err(srng_hw::restore::Error::Access)?
            != permit.setup().route().chip()
        {
            return Err(srng_hw::restore::Error::Authority);
        }
        Ok(progress)
    }

    fn recovery_io<'a>(
        allocations: &'a [Option<Armed>],
        mapping: &'a Mapping,
        pointers: &'a ReadPointers,
        remote: &'a DmaRegion,
        boot: BootIdentity,
    ) -> core::result::Result<DatapathInitializer<'a>, srng_hw::restore::Error<Error>> {
        if mapping.boot != boot
            || pointers.table.storage.boot != boot
            || pointers.table.storage.region.word_range(*remote).is_err()
            || pointers.table.retired.load(Ordering::Acquire)
            || !pointers.idle_claimed.load(Ordering::Acquire)
            || allocations.iter().any(|slot| {
                slot.as_ref()
                    .is_none_or(|allocation| allocation.boot != boot)
            })
        {
            return Err(srng_hw::restore::Error::Authority);
        }
        Ok(DatapathInitializer {
            base: Initializer {
                mapping,
                allocations,
            },
            pointers,
            pointer_words: core::slice::from_ref(remote),
            write_pointers: None,
        })
    }

    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        self.retire(proof.quiesced())?;
        release_slots(&mut self.allocations, proof)
    }

    /// Read the next exception descriptor from its checked coherent bank.
    /// The caller has already selected the origin radio from the group.
    pub(crate) fn advance(
        &mut self,
        chain: &mut rx_link::Chain<impl rx_link::ChainStorage>,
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
    pub(crate) fn reinject<T, Q, K, S: wireless_ath12k::cookie_pool::Storage<rx_owner::Buffer<T>>>(
        &mut self,
        packets: &mut rx_owner::Pool<T, S>,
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
    pub(crate) fn retire(&mut self, proof: &Quiesced) -> Result {
        self.initialized.retire(proof).map_err(|_| EINVAL)
    }

    /// Reclaim an exact old host-held link without touching descriptors.
    ///
    /// # Safety
    /// Both group producers are excluded, old packet references joined,
    /// and the original idle-list rebuild has not started.
    pub(crate) unsafe fn reclaim_for_recovery(
        &mut self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        claim: &wireless_ath12k::rx_link::Claim,
    ) -> Result<wireless_ath12k::rx_link::Reclaimed> {
        let cookie = wireless_ath12k::rx_link::LinkCookie::decode(claim.address().cookie)
            .map_err(|_| EINVAL)?;
        let (pool, _memory) = self.bank(cookie.bank())?;
        pool.reclaim_for_recovery(permit, claim).map_err(|_| EINVAL)
    }

    /// Bind one bank to its original coherent allocation, alongside its
    /// exclusive ownership state. Neither can be rebound independently.
    pub(crate) fn bank(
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
pub(crate) enum ReinjectFailure {
    Resource(Error),
    Owner(rx_owner::Error),
}

#[derive(Debug)]
pub(crate) enum ReinjectWrite {
    Link(rx_link::MemoryError<Error>),
    Ring(wireless_ath12k::ring_io::Error<Error>),
}

/// Checked word operations over a borrowed armed link bank. Only
/// BankMemory exposes the validated claim-based access path.
pub(crate) struct BankWords<'a>(&'a mut Armed);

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
pub(crate) enum LmacInitFailure {
    Resource(Error),
    Setup(dp_lmac::Error),
    Io(Error),
}

/// Prepare actual DMAC/PMAC ring storage and shared coherent pointer
/// slots. LMAC has no MMIO doorbell initialization; firmware receives
/// the addresses through the later HTT transaction.
pub(crate) fn initialize_lmac(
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

impl srng_hw::restore::RecoveryIo for DatapathInitializer<'_> {
    fn boot(&self) -> BootIdentity {
        self.base.mapping.boot
    }

    fn now_ns(&mut self) -> Result<u64> {
        use kernel::time::{ClockSource, Monotonic};
        u64::try_from(Monotonic::ktime_get()).map_err(|_| EOVERFLOW)
    }
}

impl reo_lookup::Io for Initializer<'_> {
    fn write_entry(&mut self, region: DmaRegion, words: [u32; 2]) -> Result {
        if region.bytes() != 8 {
            return Err(EINVAL);
        }
        let allocation = self.allocation(region)?;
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
pub(crate) struct DescriptorWords {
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
    pub(crate) fn into_storage(self) -> Armed {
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

    fn read(&self) -> u32 {
        // SAFETY: the constructor checked alignment and the entire word
        // inside a live mapping. The Arc retains that mapping.
        unsafe { Io::from_raw(&self.raw) }.read32(0)
    }

    fn write(&self, words: u32) {
        // SAFETY: the constructor checked alignment and the entire word
        // inside a live mapping. The Arc retains that mapping.
        let io = unsafe { Io::from_raw(&self.raw) };
        io.write32(words, 0);
    }
}

/// Original direct CE interrupt gates. Construction checks both complete
/// register words in the retained powered boot's CE mapping. All changes
/// are performed under the same IRQ-safe gate lock as the GIC ownership.
pub(super) struct DirectHostInterrupts {
    source_status: Doorbell,
    destination: Doorbell,
}

impl DirectHostInterrupts {
    pub(super) fn acquire(
        mapping: &Mapping,
        boot: BootIdentity,
        chip: ce_hw::Chip,
    ) -> Result<Option<Self>> {
        use wireless_ath12k::ce_irq::direct;
        if mapping.boot != boot || mapping.verify_fixed_windows()? != chip {
            return Err(EINVAL);
        }
        match chip {
            ce_hw::Chip::Ipq5332 => Ok(Some(Self {
                source_status: Doorbell::new(mapping, direct::SOURCE_STATUS)?,
                destination: Doorbell::new(mapping, direct::DESTINATION)?,
            })),
            ce_hw::Chip::Qcn6432 => Ok(None),
        }
    }

    pub(super) fn read(&self) -> wireless_ath12k::ce_irq::direct::Mask {
        wireless_ath12k::ce_irq::direct::Mask {
            source_status: self.source_status.read(),
            destination: self.destination.read(),
        }
    }

    pub(super) fn set(&self, mask: wireless_ath12k::ce_irq::direct::Mask, enabled: bool) {
        // These are host enable bits shared between all direct pipes,
        // not W1C interrupt-status registers. Preserve every other bit.
        let next = mask.apply(self.read(), enabled);
        for (register, bits, value) in [
            (&self.source_status, mask.source_status, next.source_status),
            (&self.destination, mask.destination, next.destination),
        ] {
            if bits != 0 {
                register.write(value);
                // Complete the device-side write before unmasking the GIC.
                let _ = register.read();
            }
        }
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

    fn retire(&self, proof: &GroupDrained<'_>) -> Result {
        if !proof.quiesced().contains(self.storage.boot) {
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
/// setup of disjoint slots or reconstruction under paired producer exclusion.
pub(crate) struct ReadPointers {
    table: SharedPointerStorage,
    umac_claimed: AtomicBool,
    idle_claimed: AtomicBool,
    ppe_claimed: AtomicBool,
    umac_bound: AtomicBool,
    lmac_claimed: AtomicBool,
    lmac_bound: AtomicBool,
}

impl ReadPointers {
    pub(crate) fn share(input: &mut Option<Armed>, boot: BootIdentity) -> Result<Arc<Self>> {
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
                ppe_claimed: AtomicBool::new(false),
                umac_bound: AtomicBool::new(false),
                lmac_claimed: AtomicBool::new(false),
                lmac_bound: AtomicBool::new(false),
            })
            .into())
    }

    /// Authorize deferred release only in the group's resource-release phase.
    pub(crate) fn retire(&self, proof: &GroupDrained<'_>) -> Result {
        self.table.retire(proof)
    }

    fn word(&self, boot: BootIdentity, region: DmaRegion) -> Result<NonNull<u32>> {
        self.table.word(boot, region)
    }

    fn observe_word(&self, boot: BootIdentity, ring_id: u8) -> Result<u32> {
        let region = self
            .table
            .storage
            .region
            .slice(u32::from(ring_id) * 4, 4)
            .map_err(|_| EINVAL)?;
        let word = self.word(boot, region)?;
        // SAFETY: the original live boot and extent were checked. The
        // helper performs a single coherent DMA READ_ONCE, no descriptor
        // access or ownership transition follows this observation.
        Ok(u32::from_le(unsafe {
            wireless_redox_dma_read_once(word.as_ptr())
        }))
    }
}

/// One initialized UMAC pointer pair. Direction is fixed in the type.
pub(crate) struct Pointer<const DESTINATION: bool> {
    remote: NonNull<u32>,
    _table: Arc<ReadPointers>,
    doorbell: Doorbell,
    recovery: Option<KBox<srng_hw::restore::Ring>>,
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
            recovery: None,
        })
    }
}

// The exclusive ring backend already owns the original descriptor
// allocation and its unique RDP slot. No new mapping or owner is made.
struct RetainedRingIo<'a> {
    mapping: &'a Mapping,
    memory: &'a DescriptorWords,
    table: &'a ReadPointers,
    parameters: srng_hw::Parameters,
    remote: NonNull<u32>,
}

impl srng_hw::Io for RetainedRingIo<'_> {
    type Error = Error;

    fn write32(&mut self, register: Register, value: u32) -> Result {
        self.mapping.write_register(register, value)
    }

    fn read32(&mut self, register: Register) -> Result<u32> {
        self.mapping.read_register(register)
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result {
        if region == self.parameters.remote {
            return self.table.table.storage.zero(region);
        }
        let ring = self
            .parameters
            .ring
            .slice(0, self.parameters.geometry.words() * 4)
            .map_err(|_| EINVAL)?;
        ring.word_range(region).map_err(|_| EINVAL)?;
        self.memory.storage.zero(region)
    }

    fn publish_dma(&mut self) -> Result {
        // SAFETY: architecture DMA write barrier.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }
}

impl srng_hw::restore::RecoveryIo for RetainedRingIo<'_> {
    fn boot(&self) -> BootIdentity {
        self.mapping.boot
    }

    fn now_ns(&mut self) -> Result<u64> {
        use kernel::time::{ClockSource, Monotonic};
        u64::try_from(Monotonic::ktime_get()).map_err(|_| EOVERFLOW)
    }
}

impl<const DESTINATION: bool> Pointer<DESTINATION> {
    fn retained_io<'a>(
        &'a mut self,
        memory: &'a DescriptorWords,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        mapping: &'a Mapping,
    ) -> core::result::Result<
        (&'a mut srng_hw::restore::Ring, RetainedRingIo<'a>),
        srng_hw::restore::Error<Error>,
    > {
        use srng_hw::restore::Error as Failure;
        let boot = permit.setup().boot();
        let chip = mapping.verify_fixed_windows().map_err(Failure::Access)?;
        if chip != permit.setup().route().chip()
            || mapping.boot != boot
            || memory.storage.boot != boot
            || self._table.table.storage.boot != boot
            || self._table.table.retired.load(Ordering::Acquire)
        {
            return Err(Failure::Authority);
        }
        let reset = self.recovery.as_deref_mut().ok_or(Failure::Authority)?;
        let parameters = *reset.parameters();
        let ring = parameters
            .ring
            .slice(0, parameters.geometry.words() * 4)
            .map_err(|_| Failure::Ownership)?;
        let range = memory
            .storage
            .region
            .word_range(ring)
            .map_err(|_| Failure::Ownership)?;
        let (region, _) = mapping
            .resolve(parameters.registers.doorbell(parameters.direction))
            .map_err(Failure::Access)?;
        if memory.words != parameters.geometry.words()
            || memory.base != range.start
            || !Arc::ptr_eq(region, &self.doorbell._region)
            || self
                ._table
                .word(boot, parameters.remote)
                .map_err(Failure::Access)?
                != self.remote
        {
            return Err(Failure::Authority);
        }
        Ok((
            reset,
            RetainedRingIo {
                mapping,
                memory,
                table: &self._table,
                parameters,
                remote: self.remote,
            },
        ))
    }
}

impl<const DESTINATION: bool> wireless_ath12k::ring_io::Reset<DescriptorWords, Mapping>
    for Pointer<DESTINATION>
{
    #[inline(never)]
    fn disable_for_recovery(
        &mut self,
        memory: &mut DescriptorWords,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        mapping: &Mapping,
    ) -> core::result::Result<u64, srng_hw::restore::Error<Error>> {
        let (reset, mut io) = self.retained_io(memory, permit, mapping)?;
        reset.disable(permit, &mut io)
    }
}

impl<const DESTINATION: bool> wireless_ath12k::ring_io::Restore<DescriptorWords, Mapping>
    for Pointer<DESTINATION>
{
    type Error = Error;

    #[inline(never)]
    fn restore_for_recovery(
        &mut self,
        memory: &mut DescriptorWords,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        mapping: &Mapping,
    ) -> core::result::Result<srng_hw::restore::Progress, srng_hw::restore::Error<Error>> {
        use srng_hw::restore::Error as Failure;
        let (reset, mut io) = self.retained_io(memory, permit, mapping)?;
        reset.restore(
            permit,
            group_ready_ns,
            &mut io,
            |_| Ok(()),
            |io| {
                if io.mapping.verify_fixed_windows().map_err(Failure::Access)?
                    != permit.setup().route().chip()
                {
                    return Err(Failure::Authority);
                }
                // SAFETY: this is the exact retained RDP slot and DMA read barrier.
                unsafe { wireless_redox_dma_rmb() };
                if unsafe { wireless_redox_dma_read_once(io.remote.as_ptr()) } != 0 {
                    return Err(Failure::Readback);
                }
                Ok(())
            },
        )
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

pub(crate) type Source = wireless_ath12k::ring_io::Source<DescriptorWords, Pointer<false>>;
pub(crate) type Destination = wireless_ath12k::ring_io::Destination<DescriptorWords, Pointer<true>>;

/// Bind the initialized source to its exact descriptor and pointer storage.
/// All resources remain with the input on validation failure.
pub(crate) fn ce_source(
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
pub(crate) fn ce_destination(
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
pub(crate) struct UmacInventory {
    workers: dp_hw::Workers,
    read: Arc<ReadPointers>,
}

impl UmacInventory {
    pub(crate) fn new(
        initialized: &mut Option<dp_hw::Initialized>,
        read: &Arc<ReadPointers>,
        mapping: &Mapping,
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
        })
    }

    pub(crate) const fn initialized(&self) -> &dp_hw::Initialized {
        self.workers.initialized()
    }

    /// Check all original host ring idle controls before packet reconciliation.
    /// The idle list is part of the same host reset inventory. No aggregate
    /// idle request or terminal fabric fence is implied.
    pub(crate) fn reset_rings_idle(&self, mapping: &Mapping) -> Result<bool> {
        let initialized = self.initialized();
        if mapping.boot != initialized.init().boot()
            || mapping.verify_fixed_windows()? != initialized.init().chip()
        {
            return Err(EINVAL);
        }
        for parameters in initialized.rings() {
            let control = parameters.map_err(|_| EINVAL)?.registers.control();
            if !srng_hw::restore::disabled_idle(mapping.read_register(control)?) {
                return Ok(false);
            }
        }
        let control = wireless_ath12k::dp_idle::control_register().map_err(|_| EINVAL)?;
        Ok(srng_hw::restore::disabled_idle(
            mapping.read_register(control)?,
        ))
    }

    /// Verify the original common cookie translation and REO routing
    /// settings after firmware reconstruction, under powered exclusion.
    #[inline(never)]
    pub(crate) fn verify_recovered(
        &self,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        setup: wireless_ath12k::htt::umac_recovery::Setup,
        mapping: &Mapping,
    ) -> Result {
        use dp_hw::retained::Error as Failure;
        if mapping.boot != setup.boot() || mapping.verify_fixed_windows()? != setup.route().chip() {
            return Err(EINVAL);
        }
        let result = self
            .initialized()
            .verify_recovered(permit, setup, |register| mapping.read_register(register));
        if let Err(error) = result {
            pr_err!(
                "Wave7 retained UMAC recovery boot={:?} error={:?}\n",
                setup.boot(),
                error
            );
            return Err(match error {
                Failure::Authority => EINVAL,
                Failure::Access(error) => error,
                _ => EIO,
            });
        }
        if mapping.verify_fixed_windows()? != setup.route().chip() {
            return Err(EINVAL);
        }
        Ok(())
    }

    pub(crate) fn complete(&self) -> bool {
        self.workers.complete()
    }

    /// Reborrow the original cursor inventory under the platform lease.
    pub(crate) fn bind<'a>(&'a mut self, mapping: &'a Mapping) -> Result<UmacBindings<'a>> {
        if mapping.boot != self.initialized().init().boot()
            || self.read.table.retired.load(Ordering::Acquire)
        {
            return Err(EINVAL);
        }
        Ok(UmacBindings {
            inventory: self,
            mapping,
        })
    }
}

struct BankIo<'a>(&'a Mapping);

impl wireless_ath12k::tx_bank::Io for BankIo<'_> {
    type Error = Error;

    fn boot(&self) -> BootIdentity {
        self.0.boot
    }

    fn write(&mut self, register: Register, value: u32) -> Result {
        self.0.write_register(register, value)
    }

    fn read(&mut self, register: Register) -> Result<u32> {
        self.0.read_register(register)
    }
}

/// Short-lived register lease. Ring claims survive across startup passes.
pub(crate) struct UmacBindings<'a> {
    inventory: &'a mut UmacInventory,
    mapping: &'a Mapping,
}

impl UmacBindings<'_> {
    /// Program the immutable bank inventory after WMI INIT, before data
    /// workers start. Every write and readback uses the original fixed UMAC
    /// mapping, including the hybrid radio.
    pub(crate) fn tx_banks(&self) -> Result<wireless_ath12k::tx_bank::Table> {
        wireless_ath12k::tx_bank::Table::initialize(
            self.initialized().init(),
            &mut BankIo(self.mapping),
        )
        .map_err(|error| match error {
            wireless_ath12k::tx_bank::Error::Io(error) => error,
            _ => EIO,
        })
    }

    pub(crate) const fn initialized(&self) -> &dp_hw::Initialized {
        self.inventory.initialized()
    }

    pub(crate) fn complete(&self) -> bool {
        self.inventory.complete()
    }

    pub(crate) fn source(&mut self, role: dp_hw::Role, ring: &mut Option<Armed>) -> Result<Source> {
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

    pub(crate) fn destination(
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
            .inventory
            .workers
            .candidate(boot, role, region)
            .map_err(|_| EINVAL)?;
        let plan = srng_hw::Plan::new(parameters).map_err(|_| EINVAL)?;
        let reset = KBox::new(
            srng_hw::restore::Ring::new(boot, plan).map_err(|_| EINVAL)?,
            GFP_KERNEL,
        )?;
        let (memory, mut pointer) =
            parts(boot, &parameters, input, &self.inventory.read, self.mapping)?;
        pointer.recovery = Some(reset);
        if self.inventory.workers.claim(boot, role, region).is_err() {
            *input = Some(memory.into_storage());
            return Err(EINVAL);
        }
        Ok((parameters.geometry, memory, pointer))
    }
}

/// One firmware-managed coherent head/tail pointer pair, with both tables
/// retained for the entire worker lifetime.
pub(crate) struct LmacPointer<const DESTINATION: bool> {
    remote: NonNull<u32>,
    host: NonNull<u32>,
    // Ordinary LMAC rings use the device-wide remote table. Independent
    // rings retain both words in the same allocation via _write.
    _read: Option<Arc<ReadPointers>>,
    _write: Arc<SharedPointerStorage>,
    refill_recovery: Option<KBox<dp_lmac::RefillReset>>,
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

/// Authority supplied only by the joined, reconciled group owner.
struct RefillContext<'a>(&'a Mapping);

struct RetainedRefillIo<'a> {
    boot: BootIdentity,
    ring: dp_lmac::Ring,
    memory: &'a Armed,
    read: &'a SharedPointerStorage,
    write: &'a SharedPointerStorage,
}

impl dp_lmac::RefillRecoveryIo for RetainedRefillIo<'_> {
    type Error = Error;

    fn boot(&self) -> BootIdentity {
        self.boot
    }

    fn now_ns(&mut self) -> Result<u64> {
        use kernel::time::{ClockSource, Monotonic};
        u64::try_from(Monotonic::ktime_get()).map_err(|_| EOVERFLOW)
    }

    fn zero_dma(&mut self, region: DmaRegion) -> Result {
        if region == self.ring.memory {
            self.memory.zero(region)
        } else if region == self.ring.remote {
            self.read.storage.zero(region)
        } else if region == self.ring.host {
            self.write.storage.zero(region)
        } else {
            Err(EINVAL)
        }
    }

    fn publish_dma(&mut self) -> Result {
        // SAFETY: architecture DMA barrier orders the original coherent writes.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }

    fn read_pointer(&mut self, region: DmaRegion) -> Result<u32> {
        let table = if region == self.ring.remote {
            self.read
        } else if region == self.ring.host {
            self.write
        } else {
            return Err(EINVAL);
        };
        let word = table.word(self.boot, region)?;
        // SAFETY: the retained table validates this original single word.
        unsafe { wireless_redox_dma_rmb() };
        Ok(u32::from_le(unsafe {
            wireless_redox_dma_read_once(word.as_ptr())
        }))
    }
}

impl wireless_ath12k::ring_io::Restore<DescriptorWords, RefillContext<'_>> for LmacPointer<false> {
    type Error = Error;

    #[inline(never)]
    fn restore_for_recovery(
        &mut self,
        memory: &mut DescriptorWords,
        permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
        group_ready_ns: u64,
        context: &RefillContext<'_>,
    ) -> core::result::Result<srng_hw::restore::Progress, srng_hw::restore::Error<Error>> {
        use srng_hw::restore::Error as Failure;
        let boot = permit.setup().boot();
        let mapping = context.0;
        let reset = self
            .refill_recovery
            .as_deref_mut()
            .ok_or(Failure::Authority)?;
        let ring = reset.ring();
        let read = &self._read.as_ref().ok_or(Failure::Authority)?.table;
        let range = memory
            .storage
            .region
            .word_range(ring.memory)
            .map_err(|_| Failure::Authority)?;
        if mapping.boot != boot
            || mapping.verify_fixed_windows().map_err(Failure::Access)?
                != permit.setup().route().chip()
            || memory.storage.boot != boot
            || memory.base != range.start
            || memory.words != ring.memory.bytes() / 4
            || read.word(boot, ring.remote).map_err(Failure::Access)? != self.remote
            || self._write.word(boot, ring.host).map_err(Failure::Access)? != self.host
        {
            return Err(Failure::Authority);
        }
        let mut io = RetainedRefillIo {
            boot,
            ring,
            memory: &memory.storage,
            read,
            write: &self._write,
        };
        // The private context is constructed only by restore_refill
        // with the paired producer-exclusion and reconciliation contract.
        reset.restore(permit, group_ready_ns, &mut io)
    }
}

/// Reset the original common RXDMA allocation and its software cursor.
///
/// # Safety
/// Both original firmware/external producers must be excluded, host workers
/// joined and packet ownership reconciled for this exact paired stage.
pub(crate) unsafe fn restore_refill(
    ring: &mut wireless_ath12k::srng::Source<LmacSource>,
    permit: &wireless_ath12k::htt::umac_recovery::StagePermit,
    group_ready_ns: u64,
    mapping: &Mapping,
) -> core::result::Result<srng_hw::restore::Progress, srng_hw::restore::Error<Error>> {
    ring.restore_for_recovery(permit, group_ready_ns, &RefillContext(mapping))
}

pub(crate) type LmacSource = wireless_ath12k::ring_io::Source<DescriptorWords, LmacPointer<false>>;
pub(crate) type LmacDestination =
    wireless_ath12k::ring_io::Destination<DescriptorWords, LmacPointer<true>>;

/// Sole inventory of LMAC workers for an initialized device. A worker
/// binding consumes its original descriptor owner and may never be repeated
/// in this epoch. WRP release is deferred until the last worker leaves.
pub(crate) struct LmacBindings {
    workers: dp_lmac::Workers,
    read: Arc<ReadPointers>,
    write: Arc<SharedPointerStorage>,
}

impl LmacBindings {
    pub(crate) fn new(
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

    pub(crate) const fn initialized(&self) -> &dp_lmac::Initialized {
        self.workers.initialized()
    }

    pub(crate) fn complete(&self) -> bool {
        self.workers.complete()
    }

    pub(crate) fn retire(&self, proof: &GroupDrained<'_>) -> Result {
        self.write.retire(proof)
    }

    pub(crate) fn source(
        &mut self,
        kind: dp_lmac::Kind,
        ring: &mut Option<Armed>,
    ) -> Result<LmacSource> {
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

    pub(crate) fn destination(&mut self, ring: &mut Option<Armed>) -> Result<LmacDestination> {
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
            _read: Some(self.read.clone()),
            _write: self.write.clone(),
            refill_recovery: match dp_lmac::RefillReset::new(boot, ring) {
                Some(reset) => Some(KBox::new(reset, GFP_KERNEL)?),
                None => None,
            },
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
pub(crate) struct Slots<T>(KVec<wireless_ath12k::ce_owner::OwnerSlot<T>>);

impl<T> Slots<T> {
    pub(crate) fn allocate(entries: u32) -> Result<Self> {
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
pub(crate) type Tx =
    wireless_ath12k::ce_owner::Tx<super::streaming::Tx, Source, Slots<super::streaming::Tx>>;
pub(crate) type Rx = wireless_ath12k::ce_owner::Rx<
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
