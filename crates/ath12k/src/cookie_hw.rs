// SPDX-License-Identifier: GPL-2.0-only
//! Group-wide PPT layout and checked SPT publication.
//!
//! TX cookies are local to the transmitting device. RX cookies identify an
//! owner across the group, so their ranges must never overlap any local TX
//! prefix or a partner RX range. Hardware receives numeric identities, not
//! pointers which host code can dereference.

use core::num::NonZeroU16;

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
pub const SPT_BYTES: u32 = SPT_ENTRIES as u32 * 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Count,
    DuplicateDevice,
    WrongBoot,
    Layout,
    Page,
    DmaView,
    OverlappingDma,
    OverlappingIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    pub boot: BootIdentity,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceLayout {
    pub boot: BootIdentity,
    pub profile: MemoryProfile,
    pub tx: Layout,
    pub rx: Layout,
    tx_pages: u16,
    rx_first: u16,
    rx_pages: u16,
}

impl DeviceLayout {
    #[must_use = "allocate the complete local SPT inventory"]
    pub const fn pages(self) -> u16 {
        self.tx_pages + self.rx_pages
    }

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
    /// # Errors
    /// Rejects an empty or oversized group, repeated physical devices,
    /// or a layout exceeding the reference 1024-entry PPT limit.
    pub fn new(members: &[Member]) -> Result<Self, Error> {
        if members.is_empty() || members.len() > MAX_CHIPS {
            return Err(Error::Count);
        }
        let mut rx_first = members
            .iter()
            .map(|member| member.tx_pages())
            .max()
            .ok_or(Error::Count)?;
        let mut layouts = [None; MAX_CHIPS];
        for (index, member) in members.iter().copied().enumerate() {
            if members[..index]
                .iter()
                .any(|other| other.boot.device == member.boot.device)
            {
                return Err(Error::DuplicateDevice);
            }
            let tx = Layout::new(0, member.tx_per_pool(), TX_POOLS).map_err(|_| Error::Layout)?;
            let rx = Layout::new(rx_first, member.rx_pages(), NonZeroU16::MIN)
                .map_err(|_| Error::Layout)?;
            layouts[index] = Some(DeviceLayout {
                boot: member.boot,
                profile: member.profile,
                tx,
                rx,
                tx_pages: member.tx_pages(),
                rx_first,
                rx_pages: member.rx_pages().get(),
            });
            rx_first += member.rx_pages().get();
        }
        if rx_first > PPT_ENTRIES {
            return Err(Error::Layout);
        }
        Ok(Self {
            members: layouts,
            count: members.len(),
        })
    }

    pub fn members(&self) -> impl Iterator<Item = DeviceLayout> + '_ {
        self.members.iter().flatten().copied()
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

    #[must_use = "retain the original coherent allocation"]
    pub const fn region(self) -> DmaRegion {
        self.region
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Page {
    pub conversion: ConversionPage,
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

#[derive(Debug)]
pub struct Table<'a> {
    pub cmem: Cmem,
    /// Local TX pages first, followed by this member's RX pages.
    pub pages: &'a [Page],
}

/// Adapter operations, serialized against group startup and teardown.
///
/// A failed operation may have partially modified hardware; the caller
/// must retain every mapping until the matching group fence.
pub trait Io {
    type Error;

    /// # Errors
    /// Propagates coherent memory access failures.
    fn write_spt(
        &mut self,
        boot: BootIdentity,
        page: DmaRegion,
        entry: u16,
        identity: u64,
    ) -> Result<(), Self::Error>;

    /// # Errors
    /// Propagates DMA publication failures.
    fn publish_dma(&mut self, boot: BootIdentity) -> Result<(), Self::Error>;

    /// # Errors
    /// Propagates CMEM access failures, including hybrid selector timeout.
    fn write_ppt(&mut self, boot: BootIdentity, address: u32, word: u32)
    -> Result<(), Self::Error>;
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
        let rx = index >= layout.tx_pages;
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

    #[must_use = "preflight actual adapter allocations against the validated metadata"]
    pub const fn tables(&self) -> &'a [Table<'a>] {
        self.tables
    }

    /// Fill every SPT before publishing any local or partner PPT entry.
    ///
    /// The platform must keep data rings quiescent throughout this operation.
    /// # Errors
    /// Returns the first adapter failure; no successful witness is returned.
    pub fn program<I: Io>(self, io: &mut I) -> Result<Programmed<'a>, I::Error> {
        for table in self.tables {
            let boot = table.cmem.boot();
            for page in table.pages {
                for (entry, identity) in (0..SPT_ENTRIES).zip(page.conversion.entries()) {
                    io.write_spt(boot, page.local.region, entry, identity)?;
                }
            }
            io.publish_dma(boot)?;
        }
        for (target, table) in self.tables.iter().enumerate() {
            for (source, owner) in self.tables.iter().enumerate() {
                for page in owner.pages.iter().copied() {
                    if let Some(view) = page.view(source, target) {
                        let address = table.cmem.base() + u32::from(page.conversion.page()) * 4;
                        io.write_ppt(table.cmem.boot(), address, view.ppt_word)?;
                    }
                }
            }
        }
        Ok(Programmed {
            layout: self.layout,
            tables: self.tables,
        })
    }
}

/// Witness that the entire group copy-cache table has been published.
#[derive(Debug)]
pub struct Programmed<'a> {
    layout: &'a GroupLayout,
    tables: &'a [Table<'a>],
}

impl<'a> Programmed<'a> {
    /// Bind successful group publication to the exact discovered member.
    ///
    /// # Errors
    /// Rejects a different boot, CMEM aperture or selected memory profile.
    pub fn member(&self, cmem: Cmem, profile: MemoryProfile) -> Result<DeviceLayout, Error> {
        let (member, table) = self
            .layout
            .members()
            .zip(self.tables)
            .find(|(member, _)| member.boot == cmem.boot())
            .ok_or(Error::WrongBoot)?;
        if table.cmem != cmem {
            return Err(Error::DmaView);
        }
        if member.profile != profile {
            return Err(Error::Layout);
        }
        Ok(member)
    }

    #[must_use = "keep the validated mapping inventory live"]
    pub const fn tables(&self) -> &'a [Table<'a>] {
        self.tables
    }
}
