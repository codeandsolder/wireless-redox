// SPDX-License-Identifier: GPL-2.0-only
//! Group-wide PPT layout and checked SPT publication.
//!
//! TX cookies are local to the transmitting device. RX cookies identify an
//! owner across the group, so their ranges must never overlap any local TX
//! prefix or a partner RX range. Hardware receives numeric identities, not
//! pointers which host code can dereference.

use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};

use crate::{
    cookie::{ConversionPage, PPT_ENTRIES, SPT_ENTRIES},
    cookie_pool::Layout,
    dp_hw::Cmem,
    qmi_host::MAX_CHIPS,
    srng_hw::DmaRegion,
    transport::BootIdentity,
    wmi_init::MemoryProfile,
};

const TX_POOLS: NonZeroU16 = NonZeroU16::MIN.saturating_add(3);
/// Size of one complete secondary pointer table in bytes.
pub const SPT_BYTES: u32 = SPT_ENTRIES as u32 * 8;

/// Failure to validate or publish the complete cookie conversion inventory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Physical group or table count is outside the supported range.
    Count,
    /// More than one member names the same physical device.
    DuplicateDevice,
    /// The supplied boot is absent from the group.
    WrongBoot,
    /// Pool geometry or memory profile does not match the layout.
    Layout,
    /// The requested secondary-table index or contents are invalid.
    Page,
    /// DMA view or hardware aperture is inconsistent.
    DmaView,
    /// DMA extents alias in a single target address space.
    OverlappingDma,
    /// Numeric descriptor identity ranges alias across pages.
    OverlappingIdentity,
    /// The publication witness has already been retired.
    Inactive,
}

/// Cookie-conversion memory profile of one physical producer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    /// Physical producer boot that owns the allocation.
    pub boot: BootIdentity,
    /// Acknowledged firmware memory profile controlling TX and RX pool sizes.
    pub profile: MemoryProfile,
}

impl Member {
    const fn tx_per_pool(self) -> NonZeroU16 {
        match self.profile {
            MemoryProfile::Default => NonZeroU16::MIN.saturating_add(63),
            MemoryProfile::Low512 | MemoryProfile::Low256 => NonZeroU16::MIN.saturating_add(31),
        }
    }

    const fn rx_pages(self) -> NonZeroU16 {
        match self.profile {
            MemoryProfile::Default => NonZeroU16::MIN.saturating_add(23),
            MemoryProfile::Low512 | MemoryProfile::Low256 => NonZeroU16::MIN.saturating_add(11),
        }
    }

    const fn tx_pages(self) -> u16 {
        self.tx_per_pool().get() * TX_POOLS.get()
    }
}

/// A dedicated PPE TX page reservation admitted before group publication.
///
/// The platform chooses capacity from its qualified EDMA/WLAN inventory.
/// Do not construct this request after any group pointer table is exposed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PpeReservation {
    /// Original WLAN device boot.
    pub boot: BootIdentity,
    /// Number of complete secondary tables for the dedicated pool.
    pub pages: NonZeroU16,
}

/// Validated local TX and group RX pointer-table layout for one device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceLayout {
    /// Physical producer boot owning the local tables.
    pub boot: BootIdentity,
    /// Memory profile used to derive table geometry.
    pub profile: MemoryProfile,
    /// Device-local ordinary TCL transmit pools.
    pub tx: Layout,
    /// Dedicated local PPE TX pool, if reserved before publication.
    pub ppe_tx: Option<Layout>,
    /// Group-disjoint receive pool layout.
    pub rx: Layout,
    tx_pages: u16,
    rx_first: u16,
    rx_pages: u16,
}

impl DeviceLayout {
    /// Number of local secondary tables, including TX and RX.
    #[must_use = "allocate the complete local SPT inventory"]
    pub const fn pages(self) -> u16 {
        self.tx_pages + self.rx_pages
    }

    /// Whether a local allocation index is in the receive range.
    #[must_use = "map only RX pages into partner devices"]
    pub const fn is_rx(self, index: u16) -> bool {
        index >= self.tx_pages && index < self.pages()
    }

    /// Whether this local allocation index is reserved for PPE TX.
    #[must_use = "keep the dedicated PPE conversion range separate from ordinary allocations"]
    pub const fn is_ppe_tx(self, index: u16) -> bool {
        let Some(ppe) = self.ppe_tx else {
            return false;
        };
        let Ok(first) = ppe.first_page(0) else {
            return false;
        };
        index >= first && index < self.tx_pages
    }

    /// Number of device-local transmit secondary tables, including PPE.
    #[must_use = "split the immutable TX and RX conversion directories"]
    pub const fn tx_pages(self) -> u16 {
        self.tx_pages
    }

    /// Hardware primary-table slot for a local secondary-table index.
    #[must_use = "translate the local SPT index to its hardware PPT slot"]
    pub const fn ppt_slot(self, index: u16) -> Option<u16> {
        if index < self.tx_pages {
            Some(index)
        } else if index < self.pages() {
            Some(self.rx_first + index - self.tx_pages)
        } else {
            None
        }
    }
}

/// All group members share one RX cookie namespace.
///
/// A mixed-profile group reserves the largest TX prefix, then assigns
/// consecutive RX ranges in platform inventory order. Equal profiles
/// produce exactly the original driver's device-index-based layout.
#[derive(Debug)]
pub struct GroupLayout {
    members: [Option<DeviceLayout>; MAX_CHIPS],
    count: usize,
}

impl GroupLayout {
    /// Construct the ordinary datapath layout without a PPE reservation.
    ///
    /// # Errors
    /// Invalid physical group or primary-table capacity.
    pub fn new(members: &[Member]) -> Result<Self, Error> {
        Self::with_ppe(members, &[])
    }

    /// Construct the complete group with optional dedicated PPE pools.
    ///
    /// Preserve the ordinary local TX cookie ranges. Each PPE range
    /// follows its own device's ordinary TX pools, and the common RX
    /// namespace follows the largest combined local TX prefix. As with
    /// ordinary TX, PPE pages are mapped only in their local WLAN device.
    /// No later addition to a published group is possible.
    ///
    /// # Errors
    /// Rejects invalid inventory, foreign or duplicate PPE reservations,
    /// or a layout exceeding the physical primary-table capacity.
    pub fn with_ppe(members: &[Member], reservations: &[PpeReservation]) -> Result<Self, Error> {
        if members.is_empty() || members.len() > MAX_CHIPS {
            return Err(Error::Count);
        }
        let mut ppe_pages = [None; MAX_CHIPS];
        for reservation in reservations {
            let index = members
                .iter()
                .position(|member| member.boot == reservation.boot)
                .ok_or(Error::WrongBoot)?;
            if ppe_pages[index].replace(reservation.pages).is_some() {
                return Err(Error::Layout);
            }
        }
        let mut tx_prefix = 0;
        for (index, member) in members.iter().enumerate() {
            if members[..index]
                .iter()
                .any(|other| other.boot.device == member.boot.device)
            {
                return Err(Error::DuplicateDevice);
            }
            let pages = Self::local_tx_pages(*member, ppe_pages[index])?;
            tx_prefix = tx_prefix.max(pages);
        }
        let rx_total: u32 = members
            .iter()
            .map(|member| u32::from(member.rx_pages().get()))
            .sum();
        if u32::from(tx_prefix) + rx_total > u32::from(PPT_ENTRIES) {
            return Err(Error::Layout);
        }

        let mut rx_first = tx_prefix;
        let mut layouts = [None; MAX_CHIPS];
        for (index, member) in members.iter().copied().enumerate() {
            let tx = Layout::new(0, member.tx_per_pool(), TX_POOLS).map_err(|_| Error::Layout)?;
            let ppe_tx = ppe_pages[index]
                .map(|pages| {
                    Layout::new(member.tx_pages(), pages, NonZeroU16::MIN)
                        .map_err(|_| Error::Layout)
                })
                .transpose()?;
            let rx = Layout::new(rx_first, member.rx_pages(), NonZeroU16::MIN)
                .map_err(|_| Error::Layout)?;
            layouts[index] = Some(DeviceLayout {
                boot: member.boot,
                profile: member.profile,
                tx,
                ppe_tx,
                rx,
                tx_pages: Self::local_tx_pages(member, ppe_pages[index])?,
                rx_first,
                rx_pages: member.rx_pages().get(),
            });
            rx_first += member.rx_pages().get();
        }
        Ok(Self {
            members: layouts,
            count: members.len(),
        })
    }

    fn local_tx_pages(member: Member, ppe: Option<NonZeroU16>) -> Result<u16, Error> {
        let pages = member
            .tx_pages()
            .checked_add(ppe.map_or(0, NonZeroU16::get))
            .ok_or(Error::Layout)?;
        if pages > PPT_ENTRIES {
            return Err(Error::Layout);
        }
        Ok(pages)
    }

    /// Assign distinct numeric identities to every descriptor across the
    /// physical inventory, including TX pages whose PPT slots overlap on
    /// different devices. No CPU pointer is stored in the hardware table.
    /// The group fence prevents a completion from a previous epoch from
    /// being admitted to a reconstructed directory.
    ///
    /// # Errors
    /// Unknown boot or page outside this member's layout.
    pub fn conversion(&self, boot: BootIdentity, index: u16) -> Result<ConversionPage, Error> {
        let mut offset = 1u64;
        for member in self.members() {
            if member.boot == boot {
                let slot = member.ppt_slot(index).ok_or(Error::Page)?;
                let base = NonZeroU64::new((offset + u64::from(index)) * u64::from(SPT_BYTES))
                    .ok_or(Error::Page)?;
                return ConversionPage::new(slot, base, NonZeroU32::MIN.saturating_add(7))
                    .map_err(|_| Error::Page);
            }
            offset += u64::from(member.pages());
        }
        Err(Error::WrongBoot)
    }

    /// Device layouts in the allocation inventory order.
    pub fn members(&self) -> impl Iterator<Item = DeviceLayout> + '_ {
        self.members.iter().flatten().copied()
    }
}

/// Allocation backend for an immutable SPT and its per-device DMA views.
///
/// Owners must release their unpublished resources on destruction; the
/// platform arms the complete inventory before advertising it to hardware.
pub trait PageIo {
    /// Allocation backend failure.
    type Error;
    /// Owner of the original immutable table RAM.
    type Ram;
    /// Owner of one streaming DMA mapping of the table.
    type View;

    /// Allocate ordinary RAM and fill all 512 little-endian identities
    /// before any mapping. Do not retain a CPU-write path after mapping.
    ///
    /// # Errors
    /// Allocation or initialization failure.
    fn fill(&mut self, conversion: ConversionPage) -> Result<Self::Ram, Self::Error>;

    /// Map the original immutable RAM for device reads in the target's
    /// DMA address space. The returned owner unmaps its exact handle.
    /// The backend must keep the original device binding valid.
    ///
    /// # Errors
    /// Mapping failure, including failure to establish device visibility.
    fn map(&mut self, ram: &Self::Ram, target: usize) -> Result<(Self::View, u64), Self::Error>;
}

/// Allocation failure separating validation from backend I/O.
#[derive(Debug, Eq, PartialEq)]
pub enum MapError<E> {
    /// Group or DMA layout failed validation.
    Layout(Error),
    /// Backend RAM allocation or mapping failed.
    Io(E),
}

/// Unpublished page ownership. Mapping owners drop before the backing
/// RAM. The caller must retain this object through all device use after
/// publication, and only drop it after the complete group fence.
#[derive(Debug)]
pub struct MappedPage<R, V> {
    _views: [Option<V>; MAX_CHIPS],
    _ram: R,
    page: Page,
}

impl<R, V> MappedPage<R, V> {
    /// Exact immutable conversion and DMA extent metadata of the acquired page.
    #[must_use = "publish the actual acquired mapping extents"]
    pub const fn metadata(&self) -> Page {
        self.page
    }
}

/// Result of acquiring one backend-owned SPT and its device mappings.
pub type Acquired<B> =
    Result<MappedPage<<B as PageIo>::Ram, <B as PageIo>::View>, MapError<<B as PageIo>::Error>>;

impl GroupLayout {
    /// Acquire exactly one immutable RAM page and all required DMA views.
    /// TX is local; RX is mapped on every member of the physical group.
    /// On any failure every successful view is destroyed before RAM.
    ///
    /// # Errors
    /// Invalid boot/page, allocation, mapping or hardware DMA extent.
    pub fn allocate_page<B: PageIo>(
        &self,
        boot: BootIdentity,
        index: u16,
        io: &mut B,
    ) -> Acquired<B> {
        let (source, layout) = self
            .members()
            .enumerate()
            .find(|(_, member)| member.boot == boot)
            .ok_or(MapError::Layout(Error::WrongBoot))?;
        let conversion = self.conversion(boot, index).map_err(MapError::Layout)?;
        let ram = io.fill(conversion).map_err(MapError::Io)?;
        let mut views = [const { None }; MAX_CHIPS];
        let mut addresses = [None; MAX_CHIPS];
        for (target, (owner, address)) in views
            .iter_mut()
            .zip(&mut addresses)
            .take(self.count)
            .enumerate()
        {
            if source == target || layout.is_rx(index) {
                let (view, raw) = io.map(&ram, target).map_err(MapError::Io)?;
                *owner = Some(view);
                *address = Some(
                    SptAddress::new(
                        DmaRegion::new(raw, SPT_BYTES)
                            .map_err(|_| MapError::Layout(Error::DmaView))?,
                    )
                    .map_err(MapError::Layout)?,
                );
            }
        }
        let local = addresses[source]
            .take()
            .ok_or(MapError::Layout(Error::DmaView))?;
        Ok(MappedPage {
            _views: views,
            _ram: ram,
            page: Page {
                conversion,
                local,
                partners: addresses,
            },
        })
    }
}

/// A single 4 KiB SPT page in one device's DMA address space.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SptAddress {
    region: DmaRegion,
    ppt_word: u32,
}

impl SptAddress {
    /// # Errors
    /// Requires one nonzero, exactly sized, 4 KiB aligned DMA page.
    pub fn new(region: DmaRegion) -> Result<Self, Error> {
        if region.bytes() != SPT_BYTES
            || region.address() == 0
            || !region.address().is_multiple_of(u64::from(SPT_BYTES))
        {
            return Err(Error::DmaView);
        }
        let ppt_word = u32::try_from(region.address() >> 12).map_err(|_| Error::DmaView)?;
        Ok(Self { region, ppt_word })
    }

    /// Original secondary-table DMA extent.
    #[must_use = "retain the original coherent allocation"]
    pub const fn region(self) -> DmaRegion {
        self.region
    }
}

/// Validated local and partner DMA views of one immutable secondary table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Page {
    /// Numeric descriptor identities contained in the table.
    pub conversion: ConversionPage,
    /// DMA view for the originating physical device.
    pub local: SptAddress,
    /// DMA views in the other radios' address spaces, indexed by group
    /// inventory order. TX pages have no partner views. The platform must
    /// keep the same backing page mapped into every supplied DMA view.
    pub partners: [Option<SptAddress>; MAX_CHIPS],
}

impl Page {
    const fn view(self, source: usize, target: usize) -> Option<SptAddress> {
        if source == target {
            Some(self.local)
        } else {
            self.partners[target]
        }
    }
}

/// Local primary-table aperture and all secondary-table metadata.
#[derive(Debug)]
pub struct Table<'a> {
    /// CMEM aperture that receives the primary-table programming.
    pub cmem: Cmem,
    /// Local ordinary TX and PPE pages first, followed by this member's RX pages.
    pub pages: &'a [Page],
}

/// Adapter operations, serialized against group startup and teardown.
///
/// A failed operation may have partially modified hardware; the caller
/// must retain every mapping until the matching group fence.
pub trait Io {
    /// Backend preparation or register-write failure.
    type Error;

    /// # Errors
    /// Establish that the exact immutable page contents and every supplied
    /// DMA view are ready for device reads. A backend may fill an unmapped
    /// page and then map it, or confirm an already filled/mapped owner.
    /// No CPU writes to a streaming-mapped SPT are permitted.
    ///
    /// # Errors
    /// Propagates page preparation or mapping validation failures.
    fn prepare_spt(&mut self, boot: BootIdentity, page: Page) -> Result<(), Self::Error>;

    /// # Errors
    /// Propagates DMA publication failures.
    fn publish_dma(&mut self, boot: BootIdentity) -> Result<(), Self::Error>;

    /// Publish one complete target table under one exclusive aperture lease.
    /// Each item is a validated device offset and its primary-table word.
    /// # Errors
    /// Propagates CMEM access failures, including hybrid selector timeout.
    fn write_ppt(
        &mut self,
        boot: BootIdentity,
        entries: impl Iterator<Item = (u32, u32)>,
    ) -> Result<(), Self::Error>;
}

/// Complete preflight of local and partner mappings, before any writes.
#[derive(Debug)]
pub struct Tables<'a> {
    layout: &'a GroupLayout,
    tables: &'a [Table<'a>],
}

fn validate_table(
    layout: DeviceLayout,
    table: &Table<'_>,
    source: usize,
    count: usize,
) -> Result<(), Error> {
    if table.cmem.boot() != layout.boot {
        return Err(Error::WrongBoot);
    }
    if table.pages.len() != usize::from(layout.pages()) {
        return Err(Error::Count);
    }
    for (index, page) in table.pages.iter().enumerate() {
        let index = u16::try_from(index).map_err(|_| Error::Count)?;
        if Some(page.conversion.page()) != layout.ppt_slot(index) {
            return Err(Error::Page);
        }
        let rx = layout.is_rx(index);
        for (target, view) in page.partners.iter().enumerate() {
            if view.is_some() != (rx && target != source && target < count) {
                return Err(Error::DmaView);
            }
        }
    }
    Ok(())
}

fn validate_overlap(tables: &[Table<'_>]) -> Result<(), Error> {
    for (source, table) in tables.iter().enumerate() {
        for (index, page) in table.pages.iter().copied().enumerate() {
            let previous = tables[..source]
                .iter()
                .enumerate()
                .flat_map(|(owner, table)| {
                    table.pages.iter().copied().map(move |page| (owner, page))
                })
                .chain(
                    table.pages[..index]
                        .iter()
                        .copied()
                        .map(|page| (source, page)),
                );
            for (owner, other) in previous {
                if page.conversion.overlaps(other.conversion) {
                    return Err(Error::OverlappingIdentity);
                }
                for target in 0..tables.len() {
                    if let (Some(a), Some(b)) =
                        (page.view(source, target), other.view(owner, target))
                        && a.region.overlaps(b.region)
                    {
                        return Err(Error::OverlappingDma);
                    }
                }
            }
        }
    }
    Ok(())
}

impl<'a> Tables<'a> {
    /// # Errors
    /// Rejects incorrect boot, count, cookie slots, DMA views or aliases.
    pub fn new(layout: &'a GroupLayout, tables: &'a [Table<'a>]) -> Result<Self, Error> {
        if tables.len() != layout.count {
            return Err(Error::Count);
        }
        for (source, (member, table)) in layout.members().zip(tables).enumerate() {
            validate_table(member, table, source, layout.count)?;
        }
        validate_overlap(tables)?;
        Ok(Self { layout, tables })
    }

    /// Original tables after complete preflight.
    #[must_use = "preflight actual adapter allocations against the validated metadata"]
    pub const fn tables(&self) -> &'a [Table<'a>] {
        self.tables
    }

    fn ppt_word(&self, target: usize, slot: u16) -> u32 {
        // TX slots are local to the target, RX slots are globally disjoint.
        // Look up by validated layout rather than searching every page.
        for (source, (member, table)) in self.layout.members().zip(self.tables).enumerate() {
            let index = if source == target && slot < member.tx_pages {
                Some(slot)
            } else {
                slot.checked_sub(member.rx_first)
                    .filter(|&offset| offset < member.rx_pages)
                    .map(|offset| member.tx_pages + offset)
            };
            if let Some(view) = index
                .and_then(|index| table.pages.get(usize::from(index)))
                .and_then(|page| page.view(source, target))
            {
                return view.ppt_word;
            }
        }
        0
    }

    /// Fill every SPT before publishing any local or partner PPT entry.
    ///
    /// Clear every unused PPT slot as well, so a warm restart cannot leave
    /// stale pointers outside the new profile. The platform must keep data
    /// rings quiescent throughout this operation.
    /// # Errors
    /// Returns the first adapter failure; no successful witness is returned.
    pub fn program<I: Io>(self, io: &mut I) -> Result<Programmed, I::Error> {
        for table in self.tables {
            let boot = table.cmem.boot();
            for &page in table.pages {
                io.prepare_spt(boot, page)?;
            }
            io.publish_dma(boot)?;
        }
        for (target, table) in self.tables.iter().enumerate() {
            io.write_ppt(
                table.cmem.boot(),
                (0..PPT_ENTRIES).map(|slot| {
                    (
                        table.cmem.base() + u32::from(slot) * 4,
                        self.ppt_word(target, slot),
                    )
                }),
            )?;
        }
        let mut members = [None; MAX_CHIPS];
        for (slot, (layout, table)) in members
            .iter_mut()
            .zip(self.layout.members().zip(self.tables))
        {
            *slot = Some((layout, table.cmem));
        }
        Ok(Programmed {
            members,
            active: true,
        })
    }
}

/// Movable witness of successful publication. The platform retains it
/// inside the owner of the actual mappings and invalidates it before release.
#[derive(Debug)]
pub struct Programmed {
    members: [Option<(DeviceLayout, Cmem)>; MAX_CHIPS],
    active: bool,
}

impl Programmed {
    /// Bind successful group publication to the exact discovered member.
    ///
    /// # Errors
    /// Rejects retirement, different boot, aperture or memory profile.
    pub fn member(&self, cmem: Cmem, profile: MemoryProfile) -> Result<DeviceLayout, Error> {
        if !self.active {
            return Err(Error::Inactive);
        }
        let (member, aperture) = self
            .members
            .iter()
            .flatten()
            .find(|(member, _)| member.boot == cmem.boot())
            .ok_or(Error::WrongBoot)?;
        if *aperture != cmem {
            return Err(Error::DmaView);
        }
        if member.profile != profile {
            return Err(Error::Layout);
        }
        Ok(*member)
    }

    /// Member layouts retained by the successful publication witness.
    #[must_use = "inspect the group publication inventory"]
    pub fn members(&self) -> impl Iterator<Item = DeviceLayout> + '_ {
        self.members.iter().flatten().map(|(layout, _)| *layout)
    }

    /// The complete group must be fenced before invalidating the witness.
    ///
    /// # Errors
    /// A partial or stale fence leaves publication unchanged.
    pub fn retire(&mut self, proof: &crate::platform_lifecycle::Quiesced) -> Result<(), Error> {
        if self.members().any(|member| !proof.contains(member.boot)) {
            return Err(Error::WrongBoot);
        }
        self.active = false;
        Ok(())
    }
}
