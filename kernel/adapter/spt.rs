// SPDX-License-Identifier: GPL-2.0-only
//! Actual immutable SPT RAM and per-radio streaming DMA address views.
//!
//! The platform keeps all bound DMA devices configured until group retirement.
//! All pages are initialized before any mapping is created, and no CPU access
//! is performed after mapping. Each read-only mapping remains owned until the
//! entire group is fenced. DMA API bounce mappings also see the same immutable
//! contents; the adapter never assumes equal DMA addresses between devices.

use super::{
    ce::{CookieCmem, Mapping},
    streaming::DeviceRef,
};
use core::{mem::ManuallyDrop, ptr::NonNull};
use kernel::{
    device::{Bound, Device},
    prelude::*,
    sync::Arc,
};
use wireless_ath12k::{
    cookie::{ConversionPage, Directory},
    cookie_hw::{self, DeviceLayout, GroupLayout, MappedPage, Member, Page, SPT_BYTES},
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
pub(crate) struct Input<'a> {
    pub device: &'a Device<Bound>,
    pub hardware: &'a dp_hw::Initialized,
}

#[derive(Clone)]
pub(crate) struct Pages(Arc<KVVec<ConversionPage>>);

impl AsRef<[ConversionPage]> for Pages {
    fn as_ref(&self) -> &[ConversionPage] {
        self.0.as_slice()
    }
}

pub(crate) type OwnedDirectory = Directory<Pages>;

struct MemberStorage {
    device_index: u8,
    layout: DeviceLayout,
    cmem: Cmem,
    backing: KVVec<Backing>,
    pages: KVVec<Page>,
    tx: OwnedDirectory,
    rx: OwnedDirectory,
}

impl MemberStorage {
    fn allocate(
        group: &GroupLayout,
        devices: &[DeviceRef],
        layout: DeviceLayout,
        device_index: u8,
        cmem: Cmem,
    ) -> Result<Self> {
        let count = usize::from(layout.pages());
        let mut backing = KVVec::with_capacity(count, GFP_KERNEL)?;
        let mut pages = KVVec::with_capacity(count, GFP_KERNEL)?;
        let tx_count = usize::from(layout.tx_pages());
        let mut tx = KVVec::with_capacity(tx_count, GFP_KERNEL)?;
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
            } else {
                tx.push(meta.conversion, GFP_KERNEL)?;
            }
        }
        Ok(Self {
            device_index,
            layout,
            cmem,
            backing,
            pages,
            tx: Directory::new(layout.boot, Pages(Arc::new(tx, GFP_KERNEL)?))
                .map_err(|_| EINVAL)?,
            rx: Directory::new(layout.boot, Pages(Arc::new(rx, GFP_KERNEL)?))
                .map_err(|_| EINVAL)?,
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
}

impl PreparedGroup {
    /// # Safety
    /// All original Linux DMA device configurations and bindings must stay
    /// valid until the group is retired, including unbind/error recovery.
    /// No datapath producer may use the PPTs before group publication.
    pub(crate) unsafe fn allocate(physical: &Inventory, input: &[Input<'_>]) -> Result<Self> {
        if input.len() != physical.boots().iter().flatten().count() || input.len() > MAX_CHIPS {
            return Err(EINVAL);
        }
        let mut inventory = KVec::with_capacity(input.len(), GFP_KERNEL)?;
        let mut devices = KVec::with_capacity(input.len(), GFP_KERNEL)?;
        for (index, item) in input.iter().enumerate() {
            let boot = item.hardware.init().boot();
            if !physical.contains(boot)
                || input[..index].iter().any(|other| {
                    core::ptr::eq(other.device, item.device) || other.hardware.init().boot() == boot
                })
            {
                return Err(EINVAL);
            }
        }
        let mut ordered = KVec::with_capacity(input.len(), GFP_KERNEL)?;
        for boot in physical.boots().iter().flatten() {
            let item = input
                .iter()
                .find(|item| item.hardware.init().boot() == *boot)
                .ok_or(EINVAL)?;
            ordered.push(item, GFP_KERNEL)?;
            inventory.push(
                Member {
                    boot: item.hardware.init().boot(),
                    profile: item.hardware.init().profile(),
                },
                GFP_KERNEL,
            )?;
            // SAFETY: caller provides the required lifetime of the binding.
            devices.push(unsafe { DeviceRef::from_bound(item.device) }, GFP_KERNEL)?;
        }
        let layout = GroupLayout::new(inventory.as_slice()).map_err(|_| EINVAL)?;
        let mut members = KVVec::with_capacity(input.len(), GFP_KERNEL)?;
        for (member, item) in layout.members().zip(ordered.iter()) {
            members.push(
                MemberStorage::allocate(
                    &layout,
                    devices.as_slice(),
                    member,
                    physical.device_index(member.boot).ok_or(EINVAL)?,
                    item.hardware.cmem(),
                )?,
                GFP_KERNEL,
            )?;
        }
        let group = Self {
            physical: *physical,
            layout,
            members,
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
    /// All pages/views already exist. Hold every dynamic CMEM selector
    /// exclusively for the complete publication; no SPT CPU writes occur.
    /// Supply mappings in ascending physical WSI index order.
    pub(crate) fn program(&mut self, mappings: &mut [Mapping]) -> Result {
        if self.attempted {
            return Err(EBUSY);
        }
        let storage = self.storage.as_ref().ok_or(EINVAL)?;
        if mappings.len() != storage.members.len() {
            return Err(EINVAL);
        }
        let tables = storage.tables()?;
        let tables =
            cookie_hw::Tables::new(&storage.layout, tables.as_slice()).map_err(|_| EINVAL)?;
        let mut devices = KVec::with_capacity(mappings.len(), GFP_KERNEL)?;
        for (member, mapping) in storage.members.iter().zip(mappings) {
            devices.push(
                PublicationDevice {
                    member,
                    access: CookieCmem::new(mapping, member.cmem)?,
                    next: 0,
                },
                GFP_KERNEL,
            )?;
        }
        self.attempted = true;
        self.programmed = Some(tables.program(&mut Publication(devices.as_mut_slice()))?);
        Ok(())
    }

    pub(super) fn inventory(&self) -> Option<&Inventory> {
        self.storage.as_ref().map(|storage| &storage.physical)
    }

    pub(crate) fn programmed(&self) -> Result<&cookie_hw::Programmed> {
        self.programmed.as_ref().ok_or(EINVAL)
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

    /// Construct the shared immutable routing index from the original
    /// physical inventory. Discovery and allocation order never renumber it.
    pub(crate) fn routing(
        &self,
        links: [Option<wireless_ath12k::rx_route::Link>; wireless_ath12k::rx_route::LINKS],
    ) -> Result<Arc<wireless_ath12k::rx_route::Group<Pages>>> {
        self.programmed()?;
        let storage = self.storage.as_ref().ok_or(EINVAL)?;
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
        Ok(Arc::new(group, GFP_KERNEL)?)
    }

    /// A partial fence must not unmap even a single partner view. Call in
    /// resource release after all group packet/command owners are drained.
    pub(crate) fn release(&mut self, proof: &GroupDrained<'_>) -> Result {
        if let Some(storage) = &self.storage {
            if &storage.physical != proof.quiesced().inventory() {
                return Err(EINVAL);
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

struct PublicationDevice<'a> {
    member: &'a MemberStorage,
    access: CookieCmem<'a>,
    next: usize,
}

struct Publication<'a, 'b>(&'a mut [PublicationDevice<'b>]);

impl<'a, 'b> Publication<'a, 'b> {
    fn device(&mut self, boot: BootIdentity) -> Result<&mut PublicationDevice<'b>> {
        self.0
            .iter_mut()
            .find(|device| device.member.layout.boot == boot)
            .ok_or(EINVAL)
    }
}

impl cookie_hw::Io for Publication<'_, '_> {
    type Error = Error;

    fn prepare_spt(&mut self, boot: BootIdentity, page: Page) -> Result {
        let device = self.device(boot)?;
        let index = device.next;
        if device.member.pages.get(index) != Some(&page)
            || !device
                .member
                .backing
                .get(index)
                .is_some_and(|backing| backing.metadata() == page)
        {
            return Err(EINVAL);
        }
        device.next += 1;
        Ok(())
    }

    fn publish_dma(&mut self, boot: BootIdentity) -> Result {
        let device = self.device(boot)?;
        if device.next != device.member.pages.len() {
            return Err(EINVAL);
        }
        // SAFETY: all immutable streaming mappings are already established.
        // Order their visibility before the first CMEM pointer publication.
        unsafe { wireless_redox_dma_wmb() };
        Ok(())
    }

    fn write_ppt(&mut self, boot: BootIdentity, address: u32, word: u32) -> Result {
        self.device(boot)?.access.write(address, word)
    }
}

fn assert_worker_mobility() {
    fn require<T: Send + 'static>() {}
    require::<ArmedGroup>();
}
