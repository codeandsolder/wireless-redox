// SPDX-License-Identifier: GPL-2.0-only
//! Checked RX completion routing across an MLO hardware group.
//! Route by the source link and registered cookie page, not the poller's
//! device, and never trust a returned virtual address as a Rust pointer.

use crate::{
    cookie::{self, COOKIE_PAGES, Cookie, DirectoryHandle, Reference, SPT_ENTRIES},
    platform_lifecycle::{Inventory, MAX_DEVICES, Quiesced},
    qmi_host::MAX_CHIPS,
    rx_wire::{BufferType, Mpdu, Msdu, PhysicalAddress, PushReason, ReoDestination, WbmRelease},
    transport::BootIdentity,
};

/// Number of source-link indices representable by REO receive descriptors.
pub const LINKS: usize = 8;
const UNREGISTERED: u8 = u8::MAX;
// Three physical radios fit into two bits; 3 denotes an unregistered page.
const PAGE_OWNER_BYTES: usize = COOKIE_PAGES as usize / 4;
const _: () = assert!(MAX_CHIPS <= 3);

/// Physical origin associated with a firmware source-link index.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    /// Stable descriptor-device index of the producer.
    pub device: u8,
    /// Radio index on the originating device.
    pub pdev: u8,
}

/// Build the hardware source-link index from each selected physical radio.
///
/// Wave 7 has one host pdev per physical device; firmware
/// pdev identifiers and WSI indices are not hardware link identifiers.
#[derive(Debug)]
pub struct Links {
    physical: Inventory,
    routes: [Option<Link>; LINKS],
    observed: [bool; MAX_DEVICES],
}

impl Links {
    /// Start with the exact boot inventory, before accepting any radio.
    #[must_use = "retain the same index until all physical radios are observed"]
    pub const fn new(physical: &Inventory) -> Self {
        Self {
            physical: *physical,
            routes: [None; LINKS],
            observed: [false; MAX_DEVICES],
        }
    }

    /// Register the actual capability-derived hardware link.
    /// # Errors
    /// Stale boot, duplicate device or link, or unrepresentable source link.
    pub fn observe(&mut self, plan: &crate::wmi_init::Plan) -> Result<(), Error> {
        let device = self
            .physical
            .device_index(plan.boot())
            .ok_or(Error::UnknownRingBoot)?;
        let link = usize::from(plan.radio().hw_link());
        let target = self.routes.get_mut(link).ok_or(Error::UnknownLink)?;
        if self.observed[usize::from(device)] || target.is_some() {
            return Err(Error::DuplicateDevice);
        }
        *target = Some(Link { device, pdev: 0 });
        self.observed[usize::from(device)] = true;
        Ok(())
    }

    /// Obtain the complete immutable index, never a partial map.
    /// # Errors
    /// An expected physical radio has not registered its link.
    pub fn complete(&self) -> Result<[Option<Link>; LINKS], Error> {
        if self
            .physical
            .boots()
            .iter()
            .zip(self.observed)
            .any(|(boot, observed)| boot.is_some() != observed)
        {
            return Err(Error::InventoryMismatch);
        }
        Ok(self.routes)
    }
}

/// Boot-qualified receive cookie directory for one physical producer.
#[derive(Clone, Debug)]
pub struct Device<D> {
    /// Stable descriptor-device index in the platform inventory.
    pub id: u8,
    /// Immutable validated RX conversion directory.
    pub directory: D,
}

/// Rejected receive route, producer identity or descriptor conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Device index or directory geometry is invalid.
    InvalidDevice,
    /// Directories do not exactly match the expected physical boot inventory.
    InventoryMismatch,
    /// A physical device or descriptor index is registered twice.
    DuplicateDevice,
    /// Two devices own the same receive cookie page.
    OverlappingCookiePage,
    /// Two directories contain ambiguous converted descriptor identities.
    OverlappingConversion,
    /// Ring belongs to an unregistered or stale physical boot.
    UnknownRingBoot,
    /// Source link does not identify a registered physical radio.
    UnknownLink,
    /// Link, boot and cookie directory disagree about the producer.
    WrongOrigin,
    /// Descriptor refers to a link rather than a packet, or vice versa.
    LinkDescriptor,
    /// Inline capture records cannot enter ordinary receive ownership.
    InlineCapture,
    /// PPE completion cannot represent all registered RX identities.
    PpeConversionWidth,
    /// Cookie conversion validation failed.
    Conversion(cookie::Error),
}

impl From<cookie::Error> for Error {
    fn from(error: cookie::Error) -> Self {
        Self::Conversion(error)
    }
}

/// The source link is known for REO, but for WBM error buffers it comes
/// from the synchronized RX TLV rather than the release descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Origin {
    /// Stable descriptor-device index of the packet owner.
    pub device: u8,
    /// Physical boot owning the packet allocation.
    pub boot: BootIdentity,
    /// Firmware source-link index, if already resolved.
    pub link: Option<u8>,
    /// Radio index on the originating device, if already resolved.
    pub pdev: Option<u8>,
}

/// Validated receive descriptor metadata from the completion or link chain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// Ordinary REO destination entry.
    Reo(ReoDestination),
    /// WBM receive exception release.
    Wbm(WbmRelease),
    /// Child buffer identified by an owned REO link descriptor.
    Link {
        /// Child packet and MSDU metadata.
        packet: crate::rx_link::Entry,
        /// Parent MPDU metadata.
        mpdu: Mpdu,
        /// Parent REO push reason.
        reason: PushReason,
    },
}

impl Event {
    /// MSDU boundary and packet metadata from the original receive descriptor.
    #[must_use = "inspect the logical MSDU boundary"]
    pub const fn msdu(self) -> Msdu {
        match self {
            Self::Reo(entry) => entry.msdu(),
            Self::Wbm(entry) => entry.msdu(),
            Self::Link { packet, .. } => packet.msdu,
        }
    }

    /// MPDU metadata from the destination, exception or parent link.
    #[must_use = "inspect MPDU metadata"]
    pub const fn mpdu(self) -> Mpdu {
        match self {
            Self::Reo(entry) => entry.mpdu(),
            Self::Wbm(entry) => entry.mpdu(),
            Self::Link { mpdu, .. } => mpdu,
        }
    }

    /// Hardware push reason selecting the receive disposition.
    #[must_use = "select the receive or error path"]
    pub const fn reason(self) -> PushReason {
        match self {
            Self::Reo(entry) => entry.reason(),
            Self::Wbm(entry) => entry.reason(),
            Self::Link { reason, .. } => reason,
        }
    }

    /// Available physical DMA address evidence for this buffer.
    #[must_use = "retain available DMA address bits"]
    pub const fn physical(self) -> PhysicalAddress {
        match self {
            Self::Reo(entry) => PhysicalAddress::Full(entry.buffer().address),
            Self::Wbm(entry) => entry.physical(),
            Self::Link { packet, .. } => PhysicalAddress::Full(packet.buffer.address),
        }
    }
}

/// A terminal RX descriptor reference validated against this group's
/// registered, epoch-specific directory. The owner pool must still match
/// the DMA window and verify that the slot is published.
#[derive(Debug, Eq, PartialEq)]
pub struct Resolved {
    origin: Origin,
    cookie: Cookie,
    event: Event,
}

impl Resolved {
    /// Original physical boot and device index for this resolved packet.
    #[must_use = "return the descriptor to its originating device"]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    /// Checked raw cookie identifying the descriptor owner.
    #[must_use = "select the published RX descriptor slot"]
    pub const fn cookie(&self) -> Cookie {
        self.cookie
    }

    /// Validated metadata retained for subsequent packet processing.
    #[must_use = "retain receive metadata for processing outside the ring lock"]
    pub const fn event(&self) -> Event {
        self.event
    }
}

/// Construct once per group registration/boot. Cookie pages must be
/// disjoint across the originating devices, including the RX PPT offsets
/// allocated for different memory profiles.
#[derive(Debug)]
pub struct Group<D> {
    physical: Inventory,
    devices: [Option<Device<D>>; MAX_CHIPS],
    links: [Option<Link>; LINKS],
    page_owner: [u8; PAGE_OWNER_BYTES],
    device_index: [u8; MAX_DEVICES],
    ppe_32bit: bool,
}

impl<D: DirectoryHandle> Group<D> {
    /// Verify that every physical producer in this routing epoch is fenced.
    #[must_use = "require a fence covering all originating devices"]
    pub fn covers(&self, proof: &Quiesced) -> bool {
        &self.physical == proof.inventory()
    }

    /// The physical inventory used to establish all packet origins.
    #[must_use = "reuse this inventory for peer and recovery ownership"]
    pub const fn inventory(&self) -> &Inventory {
        &self.physical
    }

    /// # Errors
    /// Rejects directories outside the physical inventory, duplicate devices,
    /// overlapping RX cookie pages, unregistered link origins and ambiguous
    /// converted addresses.
    #[inline(never)]
    pub fn new(
        physical: &Inventory,
        devices: impl IntoIterator<Item = Device<D>>,
        links: [Option<Link>; LINKS],
    ) -> Result<Self, Error> {
        let mut group = Self {
            physical: *physical,
            devices: [const { None }; MAX_CHIPS],
            links,
            page_owner: [UNREGISTERED; PAGE_OWNER_BYTES],
            device_index: [UNREGISTERED; MAX_DEVICES],
            ppe_32bit: true,
        };
        for (index, device) in devices.into_iter().enumerate() {
            if index >= MAX_CHIPS
                || usize::from(device.id) >= MAX_DEVICES
                || device.directory.directory().pages().is_empty()
            {
                return Err(Error::InvalidDevice);
            }
            for other in group.devices[..index].iter().flatten() {
                let other: &Device<D> = other;
                if other.id == device.id
                    || other.directory.directory().boot().device
                        == device.directory.directory().boot().device
                {
                    return Err(Error::DuplicateDevice);
                }
                // Report raw-cookie collisions first, then numeric aliases.
                if device
                    .directory
                    .directory()
                    .pages()
                    .iter()
                    .any(|page| other.directory.directory().owns_page(page.page()))
                {
                    return Err(Error::OverlappingCookiePage);
                }
                if other
                    .directory
                    .directory()
                    .overlaps(device.directory.directory())
                {
                    return Err(Error::OverlappingConversion);
                }
            }
            if physical.device_index(device.directory.directory().boot()) != Some(device.id) {
                return Err(Error::InventoryMismatch);
            }
            let slot = u8::try_from(index).map_err(|_| Error::InvalidDevice)?;
            group.device_index[usize::from(device.id)] = slot;
            for page in device.directory.directory().pages() {
                let last = Cookie::new(page.page(), SPT_ENTRIES - 1)?;
                group.ppe_32bit &= u32::try_from(page.address(last)?).is_ok();
                let page = usize::from(page.page());
                let shift = (page % 4) * 2;
                let entry = &mut group.page_owner[page / 4];
                *entry = (*entry & !(3 << shift)) | (slot << shift);
            }
            group.devices[index] = Some(device);
        }
        if group.devices.iter().flatten().count() != physical.boots().iter().flatten().count() {
            return Err(Error::InventoryMismatch);
        }
        if links.iter().flatten().any(|link| {
            group
                .device_index
                .get(usize::from(link.device))
                .is_none_or(|&index| index == UNREGISTERED)
        }) {
            return Err(Error::UnknownLink);
        }
        Ok(group)
    }

    /// Get the original directory for a registered device ID.
    #[must_use = "bind runtime packet ownership to the same group inventory"]
    pub fn member(&self, id: u8) -> Option<&Device<D>> {
        let index = *self.device_index.get(usize::from(id))?;
        self.devices.get(usize::from(index))?.as_ref()
    }

    /// # Errors
    /// Rejects a producer outside the original registered group epoch.
    pub fn check_boot(&self, boot: BootIdentity) -> Result<(), Error> {
        if !self.physical.contains(boot) {
            return Err(Error::UnknownRingBoot);
        }
        Ok(())
    }

    fn device(&self, cookie: Cookie) -> Result<&Device<D>, Error> {
        let page = usize::from(cookie.page());
        let index = (self.page_owner[page / 4] >> ((page % 4) * 2)) & 3;
        self.devices
            .get(usize::from(index))
            .and_then(Option::as_ref)
            .ok_or(Error::Conversion(cookie::Error::UnknownCookie))
    }

    fn source_origin(
        &self,
        ring_boot: BootIdentity,
        entry: ReoDestination,
    ) -> Result<Origin, Error> {
        self.check_boot(ring_boot)?;
        if entry.captured_entries() != 0 {
            return Err(Error::InlineCapture);
        }
        let link = entry.source_link();
        let route = self.links[usize::from(link)].ok_or(Error::UnknownLink)?;
        let device = self.member(route.device).ok_or(Error::UnknownLink)?;
        Ok(Origin {
            device: device.id,
            boot: device.directory.directory().boot(),
            link: Some(link),
            pdev: Some(route.pdev),
        })
    }

    /// # Errors
    /// Requires a link descriptor and a valid current producer/source-link
    /// route. Its link cookie is not resolved through the packet directory.
    pub fn reo_link(
        &self,
        ring_boot: BootIdentity,
        entry: ReoDestination,
    ) -> Result<crate::rx_link::Arrival, Error> {
        if entry.buffer_type() != BufferType::LinkDescriptor {
            return Err(Error::LinkDescriptor);
        }
        let origin = self.source_origin(ring_boot, entry)?;
        Ok(crate::rx_link::Arrival::new(origin, ring_boot, entry))
    }

    pub(crate) fn link_packet(
        &self,
        origin: Origin,
        parent: ReoDestination,
        packet: crate::rx_link::Entry,
    ) -> Result<Resolved, Error> {
        let current = self.source_origin(origin.boot, parent)?;
        if current != origin {
            return Err(Error::WrongOrigin);
        }
        let cookie = packet.buffer.cookie;
        let device = self.device(cookie)?;
        if device.id != origin.device {
            return Err(Error::WrongOrigin);
        }
        // A parent link address/converted VA is not a child packet address.
        device.directory.directory().resolve_pair(cookie, None)?;
        Ok(Resolved {
            origin,
            cookie,
            event: Event::Link {
                packet,
                mpdu: parent.mpdu(),
                reason: parent.reason(),
            },
        })
    }

    /// # Errors
    /// Rejects stale group/ring identity, link descriptors (which have
    /// separate ownership), inline capture mode, mismatched source device,
    /// or disagreement between the wire cookie and converted VA.
    /// The kernel adapter must configure capture disabled and stop or
    /// skip captured inline entries rather than interpret them as RX descriptors.
    pub fn reo(&self, ring_boot: BootIdentity, entry: ReoDestination) -> Result<Resolved, Error> {
        if entry.buffer_type() != BufferType::Msdu {
            return Err(Error::LinkDescriptor);
        }
        let origin = self.source_origin(ring_boot, entry)?;
        let cookie = entry.buffer().cookie;
        let device = self.device(cookie)?;
        if device.id != origin.device {
            return Err(Error::WrongOrigin);
        }
        device
            .directory
            .directory()
            .resolve_pair(cookie, entry.converted())?;
        Ok(Resolved {
            origin,
            cookie,
            event: Event::Reo(entry),
        })
    }

    /// # Errors
    /// Rejects stale group/ring identity, unknown origin or disagreement
    /// between the raw cookie and converted address in the WBM overlay.
    /// The source link must be read from valid, synchronized RX TLVs later.
    pub fn wbm(&self, ring_boot: BootIdentity, entry: WbmRelease) -> Result<Resolved, Error> {
        self.check_boot(ring_boot)?;
        let cookie = entry.cookie();
        let device = self.device(cookie)?;
        device
            .directory
            .directory()
            .resolve_pair(cookie, entry.converted())?;
        Ok(Resolved {
            origin: Origin {
                device: device.id,
                boot: device.directory.directory().boot(),
                link: None,
                pdev: None,
            },
            cookie,
            event: Event::Wbm(entry),
        })
    }

    pub(crate) fn validate_ppe(&self, boot: BootIdentity) -> Result<(), Error> {
        self.check_boot(boot)?;
        if !self.ppe_32bit {
            return Err(Error::PpeConversionWidth);
        }
        Ok(())
    }

    /// Resolve the converted 32-bit identity from the original EDMA
    /// TXCMPL ring. All group RX conversions must fit its wire width:
    /// otherwise truncation can alias another radio's valid identity.
    /// No raw cookie, link, or RX payload metadata exists on this path.
    pub(crate) fn ppe_return(
        &self,
        ring_boot: BootIdentity,
        converted: u32,
    ) -> Result<(Origin, Cookie), Error> {
        self.validate_ppe(ring_boot)?;
        for device in self.devices.iter().flatten() {
            let directory = device.directory.directory();
            match directory.resolve(Reference::Converted(u64::from(converted))) {
                Ok(cookie) => {
                    return Ok((
                        Origin {
                            device: device.id,
                            boot: directory.boot(),
                            link: None,
                            pdev: None,
                        },
                        cookie,
                    ));
                }
                Err(cookie::Error::UnknownConversion) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Err(cookie::Error::UnknownConversion.into())
    }

    /// Resolve WBM's late hardware-link metadata without changing the
    /// already-established DMA/refill origin.
    ///
    /// # Errors
    /// Rejects missing links or a link belonging to another device/boot.
    pub fn late_link(&self, origin: Origin, link: u8) -> Result<Origin, Error> {
        let route = self
            .links
            .get(usize::from(link))
            .copied()
            .flatten()
            .ok_or(Error::UnknownLink)?;
        if route.device != origin.device
            || !self.devices.iter().flatten().any(|device| {
                device.id == route.device && device.directory.directory().boot() == origin.boot
            })
            || origin.link.is_some_and(|known| known != link)
        {
            return Err(Error::WrongOrigin);
        }
        Ok(Origin {
            link: Some(link),
            pdev: Some(route.pdev),
            ..origin
        })
    }
}
