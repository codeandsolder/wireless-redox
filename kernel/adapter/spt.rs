// SPDX-License-Identifier: GPL-2.0-only
//! Actual immutable SPT RAM and per-radio streaming DMA address views.
//!
//! The platform keeps all bound DMA devices configured until group retirement.
//! All pages are initialized before any mapping is created, and no CPU access
//! is performed after mapping. Each read-only mapping remains owned until the
//! entire group is fenced. DMA API bounce mappings also see the same immutable
//! contents; the adapter never assumes equal DMA addresses between devices.

use super::{
    ce::CookieCmem, packets, page_pool::SharedDomain, platform_resources, streaming::DeviceRef,
};
use core::{mem::ManuallyDrop, ptr::NonNull};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    cookie::{ConversionPage, Directory, DirectoryHandle, SPT_ENTRIES},
    cookie_hw::{
        self, DeviceLayout, GroupLayout, MappedPage, Member, Page, PpeReservation, SPT_BYTES,
    },
    dp_hw::{self, Cmem},
    platform_lifecycle::{GroupDrained, Inventory},
    qmi_host::MAX_CHIPS,
    transport::BootIdentity,
};

unsafe extern "C" {
    fn wireless_redox_spt_alloc() -> *mut c_void;
    fn wireless_redox_spt_free(page: *mut c_void);
    fn wireless_redox_spt_write(
        page: *mut c_void,
        offset: u32,
        data: *const u8,
        bytes: u32,
    ) -> c_int;
    fn wireless_redox_spt_map(
        device: *mut c_void,
        page: *mut c_void,
        bytes: u32,
        address: *mut u64,
    ) -> c_int;
    fn wireless_redox_spt_unmap(device: *mut c_void, address: u64, bytes: u32);
    fn wireless_redox_dma_wmb();
}

struct Ram(NonNull<c_void>);

// SAFETY: Ram uniquely owns an ordinary kernel page, and can be released
// on another CPU. No mapping or CPU pointer is exposed by this type.
unsafe impl Send for Ram {}

impl Ram {
    fn filled(conversion: ConversionPage) -> Result<Self> {
        // SAFETY: the helper returns a uniquely owned page or null.
        let ram = Self(NonNull::new(unsafe { wireless_redox_spt_alloc() }).ok_or(ENOMEM)?);
        let mut words = conversion.entries();
        let mut offset = 0;
        let mut bytes = [0u8; 256];
        while offset < SPT_BYTES {
            for chunk in bytes.as_chunks_mut::<8>().0 {
                *chunk = words.next().ok_or(EINVAL)?.to_le_bytes();
            }
            // SAFETY: original page is exclusively owned and never mapped
            // for DMA. The helper bounds the copy and retains no pointer.
            let status =
                unsafe { wireless_redox_spt_write(ram.0.as_ptr(), offset, bytes.as_ptr(), 256) };
            if status != 0 {
                return Err(Error::from_errno(status));
            }
            offset += 256;
        }
        Ok(ram)
    }
}

impl Drop for Ram {
    fn drop(&mut self) {
        // SAFETY: all DMA views are dropped before the backing Ram field.
        unsafe { wireless_redox_spt_free(self.0.as_ptr()) };
    }
}

struct View {
    device: DeviceRef,
    address: u64,
}

impl View {
    fn map(device: DeviceRef, ram: &Ram) -> Result<Self> {
        let mut address = 0;
        // SAFETY: the device binding remains configured, and the original
        // initialized RAM page outlives every view. No subsequent CPU writes.
        let status = unsafe {
            wireless_redox_spt_map(device.raw().cast(), ram.0.as_ptr(), SPT_BYTES, &mut address)
        };
        if status != 0 {
            return Err(Error::from_errno(status));
        }
        Ok(Self { device, address })
    }
}

impl Drop for View {
    fn drop(&mut self) {
        // SAFETY: exact successful map, same device/extent/direction.
        // Either unpublished, or the complete producer group is fenced.
        unsafe { wireless_redox_spt_unmap(self.device.raw().cast(), self.address, SPT_BYTES) };
    }
}

struct AllocationIo<'a>(&'a [DeviceRef]);

impl cookie_hw::PageIo for AllocationIo<'_> {
    type Error = Error;
    type Ram = Ram;
    type View = View;

    fn fill(&mut self, conversion: ConversionPage) -> Result<Ram> {
        Ram::filled(conversion)
    }

    fn map(&mut self, ram: &Ram, target: usize) -> Result<(View, u64)> {
        let view = View::map(self.0.get(target).ok_or(EINVAL)?.clone(), ram)?;
        let address = view.address;
        Ok((view, address))
    }
}

type Backing = MappedPage<Ram, View>;

/// One member's original bound device and initialized register geometry.
pub(super) struct Input {
    resources: platform_resources::Owner,
    member: Member,
    plan: wireless_ath12k::wmi_init::Plan,
    cmem: Cmem,
}

impl Input {
    pub(super) fn new(
        resources: &platform_resources::Owner,
        hardware: &dp_hw::Initialized,
    ) -> Result<Self> {
        let init = hardware.init();
        if resources.boot() != init.boot() || resources.chip() != init.chip() {
            return Err(EINVAL);
        }
        Ok(Self {
            resources: resources.clone(),
            member: Member {
                boot: init.boot(),
                profile: init.profile(),
            },
            plan: *init,
            cmem: hardware.cmem(),
        })
    }

    pub(super) fn matches(&self, plan: &wireless_ath12k::wmi_init::Plan) -> bool {
        &self.plan == plan
    }

    pub(super) fn boot(&self) -> BootIdentity {
        self.member.boot
    }
}

pub(crate) struct Pages(KVVec<ConversionPage>);

impl AsRef<[ConversionPage]> for Pages {
    fn as_ref(&self) -> &[ConversionPage] {
        self.0.as_slice()
    }
}

#[derive(Clone)]
pub(crate) struct OwnedDirectory(Arc<Directory<Pages>>);

impl OwnedDirectory {
    /// Exact immutable directory identity, not merely equal page numbers.
    pub(super) fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    fn new(boot: BootIdentity, pages: KVVec<ConversionPage>) -> Result<Self> {
        let directory = Directory::new(boot, Pages(pages)).map_err(|_| EINVAL)?;
        Ok(Self(Arc::new(directory, GFP_KERNEL)?))
    }
}

impl core::ops::Deref for OwnedDirectory {
    type Target = Directory<Pages>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DirectoryHandle for OwnedDirectory {
    type Pages = Pages;

    fn directory(&self) -> &Directory<Pages> {
        self
    }
}

struct MemberStorage {
    device_index: u8,
    resources: platform_resources::Owner,
    layout: DeviceLayout,
    cmem: Cmem,
    backing: KVVec<Backing>,
    pages: KVVec<Page>,
    tx: OwnedDirectory,
    ppe_tx: Option<OwnedDirectory>,
    ppe_issued: bool,
    ppe_fenced: bool,
    rx: OwnedDirectory,
}

impl MemberStorage {
    // Allocate one complete member outside the group construction frame.
    #[inline(never)]
    fn allocate(
        group: &GroupLayout,
        devices: &[DeviceRef],
        layout: DeviceLayout,
        device_index: u8,
        input: &Input,
    ) -> Result<Self> {
        let count = usize::from(layout.pages());
        let mut backing = KVVec::with_capacity(count, GFP_KERNEL)?;
        let mut pages = KVVec::with_capacity(count, GFP_KERNEL)?;
        let tx_count = usize::from(layout.tx_pages());
        let ppe_count = layout.ppe_tx.map_or(0, |layout| {
            layout.slots_per_pool() / usize::from(SPT_ENTRIES)
        });
        let mut tx = KVVec::with_capacity(tx_count - ppe_count, GFP_KERNEL)?;
        let mut ppe_tx = KVVec::with_capacity(ppe_count, GFP_KERNEL)?;
        let mut rx = KVVec::with_capacity(count - tx_count, GFP_KERNEL)?;
        for index in 0..layout.pages() {
            let owner = group
                .allocate_page(layout.boot, index, &mut AllocationIo(devices))
                .map_err(|error| match error {
                    cookie_hw::MapError::Layout(_) => EINVAL,
                    cookie_hw::MapError::Io(error) => error,
                })?;
            let meta = owner.metadata();
            backing.push(owner, GFP_KERNEL)?;
            pages.push(meta, GFP_KERNEL)?;
            if layout.is_rx(index) {
                rx.push(meta.conversion, GFP_KERNEL)?;
            } else if layout.is_ppe_tx(index) {
                ppe_tx.push(meta.conversion, GFP_KERNEL)?;
            } else {
                tx.push(meta.conversion, GFP_KERNEL)?;
            }
        }
        Ok(Self {
            device_index,
            resources: input.resources.clone(),
            layout,
            cmem: input.cmem,
            backing,
            pages,
            tx: OwnedDirectory::new(layout.boot, tx)?,
            ppe_tx: if layout.ppe_tx.is_some() {
                Some(OwnedDirectory::new(layout.boot, ppe_tx)?)
            } else {
                None
            },
            ppe_issued: false,
            ppe_fenced: false,
            rx: OwnedDirectory::new(layout.boot, rx)?,
        })
    }

    fn table(&self) -> cookie_hw::Table<'_> {
        cookie_hw::Table {
            cmem: self.cmem,
            pages: self.pages.as_slice(),
        }
    }

    fn directory(&self, rx: bool) -> &OwnedDirectory {
        if rx { &self.rx } else { &self.tx }
    }
}

/// Fully mapped but never published. Dropping this object rolls back every
/// mapping, on allocation or preflight failure as well as normal abandonment.
pub(crate) struct PreparedGroup {
    physical: Inventory,
    layout: GroupLayout,
    members: KVVec<MemberStorage>,
    ppe_domain: Option<SharedDomain>,
}

impl PreparedGroup {
    /// All input members retain their original exclusive platform binding,
    /// whose acquisition contract covers DMA views through group recovery.
    pub(super) fn allocate(
        physical: &Inventory,
        input: &[&Input],
        ppe: &[PpeReservation],
        ppe_domain: Option<&SharedDomain>,
    ) -> Result<Self> {
        if input.len() != physical.boots().iter().flatten().count()
            || input.len() > MAX_CHIPS
            || ppe.is_empty() != ppe_domain.is_none()
        {
            return Err(EINVAL);
        }
        let mut inventory = KVec::with_capacity(input.len(), GFP_KERNEL)?;
        let mut devices: KVec<DeviceRef> = KVec::with_capacity(input.len(), GFP_KERNEL)?;
        let mut ordered = KVec::with_capacity(input.len(), GFP_KERNEL)?;
        for boot in physical.boots().iter().flatten() {
            let item = input
                .iter()
                .copied()
                .find(|item| item.boot() == *boot)
                .ok_or(EINVAL)?;
            let device = item.resources.with(|armed| Ok(armed.device().clone()))?;
            if devices.iter().any(|other| other.raw() == device.raw())
                || ppe_domain.is_some_and(|domain| domain.raw() == device.raw())
            {
                return Err(EINVAL);
            }
            devices.push(device, GFP_KERNEL)?;
            ordered.push(item, GFP_KERNEL)?;
            inventory.push(item.member, GFP_KERNEL)?;
        }
        let layout = GroupLayout::with_ppe(inventory.as_slice(), ppe).map_err(|_| EINVAL)?;
        let mut members = KVVec::with_capacity(input.len(), GFP_KERNEL)?;
        for (member, item) in layout.members().zip(ordered.iter()) {
            members.push(
                MemberStorage::allocate(
                    &layout,
                    devices.as_slice(),
                    member,
                    physical.device_index(member.boot).ok_or(EINVAL)?,
                    item,
                )?,
                GFP_KERNEL,
            )?;
        }
        let group = Self {
            physical: *physical,
            layout,
            members,
            ppe_domain: ppe_domain.cloned(),
        };
        {
            let tables = group.tables()?;
            cookie_hw::Tables::new(&group.layout, tables.as_slice()).map_err(|_| EINVAL)?;
        }
        Ok(group)
    }

    fn tables(&self) -> Result<KVec<cookie_hw::Table<'_>>> {
        let mut tables = KVec::with_capacity(self.members.len(), GFP_KERNEL)?;
        for member in self.members.iter() {
            tables.push(member.table(), GFP_KERNEL)?;
        }
        Ok(tables)
    }

    /// Retain the complete group even if the first CMEM write fails.
    pub(crate) fn arm(self) -> ArmedGroup {
        ArmedGroup {
            storage: Some(ManuallyDrop::new(self)),
            attempted: false,
            programmed: None,
        }
    }
}

pub(crate) struct ArmedGroup {
    storage: Option<ManuallyDrop<PreparedGroup>>,
    attempted: bool,
    programmed: Option<cookie_hw::Programmed>,
}

impl ArmedGroup {
    /// All pages/views already exist. Preflight every original aperture
    /// before writing, then take one exclusive platform lease per target
    /// table. The caller serializes the whole publication against recovery.
    pub(super) fn program(&mut self) -> Result {
        if self.attempted {
            return Err(EBUSY);
        }
        let storage = self.storage.as_ref().ok_or(EINVAL)?;
        let tables = storage.tables()?;
        let tables =
            cookie_hw::Tables::new(&storage.layout, tables.as_slice()).map_err(|_| EINVAL)?;
        for member in storage.members.iter() {
            member.resources.with(|armed| {
                CookieCmem::new(armed.mapping()?, member.cmem)?;
                Ok(())
            })?;
        }
        self.attempted = true;
        self.programmed = Some(tables.program(&mut Publication {
            members: storage.members.as_slice(),
            next: [0; MAX_CHIPS],
        })?);
        Ok(())
    }

    pub(super) fn inventory(&self) -> Option<&Inventory> {
        self.storage.as_ref().map(|storage| &storage.physical)
    }

    pub(crate) fn programmed(&self) -> Result<&cookie_hw::Programmed> {
        self.programmed.as_ref().ok_or(EINVAL)
    }

    /// Every secondary table view in this radio's own DMA address space,
    /// including RX tables whose RAM originates on another radio.
    pub(super) fn append_regions(
        &self,
        boot: BootIdentity,
        output: &mut KVVec<wireless_ath12k::srng_hw::DmaRegion>,
    ) -> Result {
        self.programmed()?;
        let storage = self.storage.as_ref().ok_or(EINVAL)?;
        let target = storage
            .members
            .iter()
            .position(|member| member.layout.boot == boot)
            .ok_or(EINVAL)?;
        for (source, member) in storage.members.iter().enumerate() {
            for page in member.pages.iter() {
                let view = if source == target {
                    Some(page.local)
                } else {
                    page.partners[target]
                };
                if let Some(view) = view {
                    output.push(view.region(), GFP_KERNEL)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn ppe_domain(&self) -> Result<Option<&SharedDomain>> {
        self.programmed()?;
        Ok(self.storage.as_ref().ok_or(EINVAL)?.ppe_domain.as_ref())
    }

    pub(crate) fn directory(&self, boot: BootIdentity, rx: bool) -> Result<&OwnedDirectory> {
        self.programmed()?;
        Ok(self
            .storage
            .as_ref()
            .ok_or(EINVAL)?
            .members
            .iter()
            .find(|member| member.layout.boot == boot)
            .ok_or(EINVAL)?
            .directory(rx))
    }

    /// Issue the dedicated PPE pool once from the already programmed
    /// directory. A failed allocation leaves the issuance authority intact.
    /// A scoped EDMA restart must retain and reuse the issued pool.
    pub(super) fn take_ppe_tx(&mut self, boot: BootIdentity) -> Result<packets::PpeTx> {
        self.programmed()?;
        let storage = self.storage.as_mut().ok_or(EINVAL)?;
        let edma = storage.ppe_domain.as_ref().ok_or(EINVAL)?.boot();
        let physical = storage.physical;
        let member = storage
            .members
            .iter_mut()
            .find(|member| member.layout.boot == boot)
            .ok_or(EINVAL)?;
        let layout = member.layout.ppe_tx.ok_or(ENODEV)?;
        if member.ppe_issued {
            return Err(EBUSY);
        }
        let pool = packets::PpeTx::new(
            &physical,
            boot,
            edma,
            layout,
            member.ppe_tx.as_ref().ok_or(EINVAL)?,
        )?;
        member.ppe_issued = true;
        member.ppe_fenced = false;
        Ok(pool)
    }

    /// Join the issued pool only after its original backend has retired
    /// and the full group drain proof exists. Keep both mappings and the
    /// issuance obligation on failure.
    pub(super) fn return_ppe_tx(
        &mut self,
        boot: BootIdentity,
        returned: &mut Option<packets::PpeTx>,
        proof: &GroupDrained<'_>,
    ) -> Result {
        let storage = self.storage.as_mut().ok_or(EINVAL)?;
        if &storage.physical != proof.quiesced().inventory() {
            return Err(EINVAL);
        }
        let member = storage
            .members
            .iter_mut()
            .find(|member| member.layout.boot == boot)
            .ok_or(EINVAL)?;
        if !member.ppe_issued || !member.ppe_fenced {
            return Err(EINVAL);
        }
        let original = member.ppe_tx.as_ref().ok_or(EINVAL)?;
        let layout = member.layout.ppe_tx.ok_or(EINVAL)?;
        let pool = returned.as_mut().ok_or(EINVAL)?;
        pool.retire(boot, layout, original, proof)?;
        drop(returned.take());
        member.ppe_tx = None;
        member.ppe_issued = false;
        Ok(())
    }

    /// Construct the shared immutable routing index from the original
    /// physical inventory. Discovery and allocation order never renumber it.
    pub(crate) fn routing(
        &self,
        links: [Option<wireless_ath12k::rx_route::Link>; wireless_ath12k::rx_route::LINKS],
    ) -> Result<Arc<wireless_ath12k::rx_route::Group<OwnedDirectory>>> {
        self.programmed()?;
        let storage = self.storage.as_ref().ok_or(EINVAL)?;
        let output = kernel::sync::UniqueArc::new_uninit(GFP_KERNEL)?;
        let group = wireless_ath12k::rx_route::Group::new(
            &storage.physical,
            storage
                .members
                .iter()
                .map(|member| wireless_ath12k::rx_route::Device {
                    id: member.device_index,
                    directory: member.rx.clone(),
                }),
            links,
        )
        .map_err(|_| EINVAL)?;
        Ok(output.write(group).into())
    }

    /// Join the actual permanently fenced PPE node before any shared RX
    /// mapping can be retired. A never-issued pool cannot expose a node.
    pub(super) fn accept_ppe_fence(
        &mut self,
        receipt: &mut Option<wireless_ath12k::ppe_direct_switch::GroupFence>,
    ) -> Result {
        let fence = receipt.as_ref().ok_or(EINVAL)?;
        let storage = self.storage.as_mut().ok_or(EINVAL)?;
        if fence.inventory() != &storage.physical
            || !storage
                .ppe_domain
                .as_ref()
                .is_some_and(|domain| domain.boot() == fence.edma())
        {
            return Err(EINVAL);
        }
        let member = storage
            .members
            .iter_mut()
            .find(|member| member.layout.boot == fence.boot())
            .ok_or(EINVAL)?;
        let layout = member.layout.ppe_tx.ok_or(EINVAL)?;
        if !member.ppe_issued
            || member.ppe_fenced
            || fence.binding()
                != (wireless_ath12k::ppe_direct_switch::TxBinding { layout, index: 0 })
        {
            return Err(EINVAL);
        }
        member.ppe_fenced = true;
        *receipt = None;
        Ok(())
    }

    pub(super) fn ppe_fenced(&self) -> bool {
        self.storage.as_ref().is_none_or(|storage| {
            storage
                .members
                .iter()
                .all(|member| !member.ppe_issued || member.ppe_fenced)
        })
    }

    pub(super) fn ppe_joined(&self) -> bool {
        self.storage
            .as_ref()
            .is_none_or(|storage| storage.members.iter().all(|member| !member.ppe_issued))
    }

    /// A partial fence must not unmap even a single partner view. Call in
    /// resource release after all group packet/command owners are drained.
    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if let Some(storage) = &self.storage {
            if &storage.physical != proof.quiesced().inventory() {
                return Err(EINVAL);
            }
            if storage.members.iter().any(|member| member.ppe_issued) {
                return Err(EBUSY);
            }
        }
        if let Some(programmed) = &mut self.programmed {
            programmed.retire(proof.quiesced()).map_err(|_| EINVAL)?;
        }
        self.programmed = None;
        self.attempted = true;
        if let Some(storage) = self.storage.take() {
            drop(ManuallyDrop::into_inner(storage));
        }
        Ok(())
    }
}

struct Publication<'a> {
    members: &'a [MemberStorage],
    next: [usize; MAX_CHIPS],
}

impl Publication<'_> {
    fn index(&self, boot: BootIdentity) -> Result<usize> {
        self.members
            .iter()
            .position(|member| member.layout.boot == boot)
            .ok_or(EINVAL)
    }
}

impl cookie_hw::Io for Publication<'_> {
    type Error = Error;

    fn prepare_spt(&mut self, boot: BootIdentity, page: Page) -> Result {
        let index = self.index(boot)?;
        let member = &self.members[index];
        let next = &mut self.next[index];
        if member.pages.get(*next) != Some(&page)
            || !member
                .backing
                .get(*next)
                .is_some_and(|backing| backing.metadata() == page)
        {
            return Err(EINVAL);
        }
        *next += 1;
        Ok(())
    }

    fn publish_dma(&mut self, boot: BootIdentity) -> Result {
        let index = self.index(boot)?;
        if self.next[index] != self.members[index].pages.len() {
            return Err(EINVAL);
        }
        // SAFETY: all immutable streaming mappings are already established.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }

    fn write_ppt(
        &mut self,
        boot: BootIdentity,
        entries: impl Iterator<Item = (u32, u32)>,
    ) -> Result {
        let member = &self.members[self.index(boot)?];
        member.resources.with(|armed| {
            let mut access = CookieCmem::new(armed.mapping()?, member.cmem)?;
            for (address, word) in entries {
                access.write(address, word)?;
            }
            Ok(())
        })
    }
}

fn assert_worker_mobility() {
    fn require<T: Send + 'static>() {}
    require::<ArmedGroup>();
}
