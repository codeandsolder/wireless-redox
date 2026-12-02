// SPDX-License-Identifier: GPL-2.0-only
//! Checked RX completion routing across an MLO hardware group.
//! Route by the source link and registered cookie page, not the poller's
//! device, and never trust a returned virtual address as a Rust pointer.

use crate::{
    cookie::{self, COOKIE_PAGES, ConversionPage, Cookie, Directory},
    qmi_host::MAX_CHIPS,
    rx_wire::{BufferType, Mpdu, Msdu, PhysicalAddress, PushReason, ReoDestination, WbmRelease},
    transport::BootIdentity,
};

pub const LINKS: usize = 8;
const UNREGISTERED: u8 = u8::MAX;
// Three physical radios fit into two bits; 3 denotes an unregistered page.
const PAGE_OWNER_BYTES: usize = COOKIE_PAGES as usize / 4;
const _: () = assert!(MAX_CHIPS <= 3);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Link {
    pub device: u8,
    pub pdev: u8,
}

#[derive(Clone, Debug)]
pub struct Device<P> {
    pub id: u8,
    pub directory: Directory<P>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidDevice,
    DuplicateDevice,
    OverlappingCookiePage,
    OverlappingConversion,
    UnknownRingBoot,
    UnknownLink,
    WrongOrigin,
    LinkDescriptor,
    InlineCapture,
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
    pub device: u8,
    pub boot: BootIdentity,
    pub link: Option<u8>,
    pub pdev: Option<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    Reo(ReoDestination),
    Wbm(WbmRelease),
    Link {
        packet: crate::rx_link::Entry,
        mpdu: Mpdu,
        reason: PushReason,
    },
}

impl Event {
    #[must_use = "inspect the logical MSDU boundary"]
    pub const fn msdu(self) -> Msdu {
        match self {
            Self::Reo(entry) => entry.msdu(),
            Self::Wbm(entry) => entry.msdu(),
            Self::Link { packet, .. } => packet.msdu,
        }
    }

    #[must_use = "inspect MPDU metadata"]
    pub const fn mpdu(self) -> Mpdu {
        match self {
            Self::Reo(entry) => entry.mpdu(),
            Self::Wbm(entry) => entry.mpdu(),
            Self::Link { mpdu, .. } => mpdu,
        }
    }

    #[must_use = "select the receive or error path"]
    pub const fn reason(self) -> PushReason {
        match self {
            Self::Reo(entry) => entry.reason(),
            Self::Wbm(entry) => entry.reason(),
            Self::Link { reason, .. } => reason,
        }
    }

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
    #[must_use = "return the descriptor to its originating device"]
    pub const fn origin(&self) -> Origin {
        self.origin
    }

    #[must_use = "select the published RX descriptor slot"]
    pub const fn cookie(&self) -> Cookie {
        self.cookie
    }

    #[must_use = "retain receive metadata for processing outside the ring lock"]
    pub const fn event(&self) -> Event {
        self.event
    }
}

/// Construct once per group registration/boot. Cookie pages must be
/// disjoint across the originating devices, including the RX PPT offsets
/// allocated for different memory profiles.
#[derive(Debug)]
pub struct Group<P> {
    devices: [Option<Device<P>>; MAX_CHIPS],
    links: [Option<Link>; LINKS],
    page_owner: [u8; PAGE_OWNER_BYTES],
    device_index: [u8; LINKS],
}

impl<P: AsRef<[ConversionPage]>> Group<P> {
    /// Verify that every physical producer in this routing epoch is fenced.
    #[must_use = "require a fence covering all originating devices"]
    pub fn covers(&self, proof: &crate::platform_lifecycle::Quiesced) -> bool {
        self.devices
            .iter()
            .flatten()
            .all(|device| proof.contains(device.directory.boot()))
    }

    /// # Errors
    /// Rejects duplicate devices, overlapping RX cookie pages, unregistered
    /// link origins, ambiguous converted addresses and more than three physical chips.
    pub fn new(
        devices: impl IntoIterator<Item = Device<P>>,
        links: [Option<Link>; LINKS],
    ) -> Result<Self, Error> {
        let mut inventory = [const { None }; MAX_CHIPS];
        let mut page_owner = [UNREGISTERED; PAGE_OWNER_BYTES];
        let mut device_index = [UNREGISTERED; LINKS];
        for (index, device) in devices.into_iter().enumerate() {
            if index >= MAX_CHIPS
                || usize::from(device.id) >= LINKS
                || device.directory.pages().is_empty()
            {
                return Err(Error::InvalidDevice);
            }
            for other in inventory[..index].iter().flatten() {
                let other: &Device<P> = other;
                if other.id == device.id
                    || other.directory.boot().device == device.directory.boot().device
                {
                    return Err(Error::DuplicateDevice);
                }
                // Report raw-cookie collisions first, then numeric aliases.
                if device
                    .directory
                    .pages()
                    .iter()
                    .any(|page| other.directory.owns_page(page.page()))
                {
                    return Err(Error::OverlappingCookiePage);
                }
                if other.directory.overlaps(&device.directory) {
                    return Err(Error::OverlappingConversion);
                }
            }
            let slot = u8::try_from(index).map_err(|_| Error::InvalidDevice)?;
            device_index[usize::from(device.id)] = slot;
            for page in device.directory.pages() {
                let page = usize::from(page.page());
                let shift = (page % 4) * 2;
                let entry = &mut page_owner[page / 4];
                *entry = (*entry & !(3 << shift)) | (slot << shift);
            }
            inventory[index] = Some(device);
        }
        if inventory[0].is_none() {
            return Err(Error::InvalidDevice);
        }
        if links.iter().flatten().any(|link| {
            device_index
                .get(usize::from(link.device))
                .is_none_or(|&index| index == UNREGISTERED)
        }) {
            return Err(Error::UnknownLink);
        }
        Ok(Self {
            devices: inventory,
            links,
            page_owner,
            device_index,
        })
    }

    /// Get the original directory for a registered device ID.
    #[must_use = "bind runtime packet ownership to the same group inventory"]
    pub fn member(&self, id: u8) -> Option<&Device<P>> {
        let index = *self.device_index.get(usize::from(id))?;
        self.devices.get(usize::from(index))?.as_ref()
    }

    /// # Errors
    /// Rejects a producer outside the original registered group epoch.
    pub fn check_boot(&self, boot: BootIdentity) -> Result<(), Error> {
        if !self
            .devices
            .iter()
            .flatten()
            .any(|device| device.directory.boot() == boot)
        {
            return Err(Error::UnknownRingBoot);
        }
        Ok(())
    }

    fn device(&self, cookie: Cookie) -> Result<&Device<P>, Error> {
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
            boot: device.directory.boot(),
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
        device.directory.resolve_pair(cookie, None)?;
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
        device.directory.resolve_pair(cookie, entry.converted())?;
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
        device.directory.resolve_pair(cookie, entry.converted())?;
        Ok(Resolved {
            origin: Origin {
                device: device.id,
                boot: device.directory.boot(),
                link: None,
                pdev: None,
            },
            cookie,
            event: Event::Wbm(entry),
        })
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
            || !self
                .devices
                .iter()
                .flatten()
                .any(|device| device.id == route.device && device.directory.boot() == origin.boot)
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
