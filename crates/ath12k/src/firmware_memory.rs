// SPDX-License-Identifier: GPL-2.0-only
//! Wave 7 fixed-reservation planning, independent of mapping and DMA ownership.
//!
//! Patch 701 defines the named reservations; 711 distinguishes Q6-owned
//! DDR/BDF, while 716/717 separate logical MLO size from the APSS extent.
//! Platform code supplies the resolved reservations and BDF address.

use core::num::{NonZeroU32, NonZeroU64};

use crate::qmi::{MemoryGrant, MemoryRequest, MemorySegment, MemoryType};

const AFC_OFFSET: u64 = 0xd8000;
const AFC_MAX_SIZE: u32 = 0x2000;

/// Fixed-memory reservation or placement validation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// A physical address or extent cannot be represented.
    AddressOverflow,
    /// A supported memory segment requires a nonzero size.
    EmptySegment(MemoryType),
    /// Required physical reservation is absent.
    MissingReservation(MemoryType),
    /// Requested extent does not fit its reserved physical range.
    OutsideReservation(MemoryType),
    /// AFC request exceeds the reserved maximum size.
    AfcTooLarge,
}

/// Checked physical reservation with a nonzero base and length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservation {
    base: NonZeroU64,
    size: NonZeroU64,
}

impl Reservation {
    /// Construct a physical reservation with a representable exclusive end.
    ///
    /// # Errors
    /// The physical range must not overflow.
    pub fn new(base: u64, size: u64) -> Result<Self, Error> {
        let base = NonZeroU64::new(base).ok_or(Error::AddressOverflow)?;
        let size = NonZeroU64::new(size).ok_or(Error::AddressOverflow)?;
        base.get()
            .checked_add(size.get())
            .ok_or(Error::AddressOverflow)?;
        Ok(Self { base, size })
    }

    /// Starting physical address of the reservation.
    #[must_use = "use the actual reserved memory base"]
    pub const fn base(self) -> NonZeroU64 {
        self.base
    }

    /// Whether this physical address belongs to the reservation.
    #[must_use = "validate firmware placement against the reservation"]
    pub const fn contains(self, address: u64) -> bool {
        address >= self.base.get() && address - self.base.get() < self.size.get()
    }

    /// Whether two reserved physical extents share any bytes.
    #[must_use = "reject aliasing independently owned reservations"]
    pub const fn overlaps(self, other: Self) -> bool {
        self.contains(other.base.get()) || other.contains(self.base.get())
    }

    fn exact(self, offset: u64, size: NonZeroU32, kind: MemoryType) -> Result<Span, Error> {
        let span = self.clipped(offset, size, kind)?;
        if span.size != size {
            return Err(Error::OutsideReservation(kind));
        }
        Ok(span)
    }

    fn clipped(self, offset: u64, size: NonZeroU32, kind: MemoryType) -> Result<Span, Error> {
        let remaining = self
            .size
            .get()
            .checked_sub(offset)
            .ok_or(Error::OutsideReservation(kind))?;
        let length = NonZeroU32::new(
            u32::try_from(remaining.min(u64::from(size.get())))
                .map_err(|_| Error::AddressOverflow)?,
        )
        .ok_or(Error::OutsideReservation(kind))?;
        let address = self
            .base
            .checked_add(offset)
            .ok_or(Error::AddressOverflow)?;
        Ok(Span {
            address,
            size: length,
        })
    }
}

/// Physical extent; never a CPU pointer or proof of mapping permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Span {
    /// Start of the physical extent.
    pub address: NonZeroU64,
    /// Length of the physical extent in bytes.
    pub size: NonZeroU32,
}

/// Fixed-memory addressing policy of the physical bus.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Bus {
    /// Hybrid Q6-managed DDR and board-data memory are firmware-only.
    HybridQ6,
    /// Other fixed-memory profiles expose DDR and board data to the host.
    OtherFixed,
}

/// Complete resolved fixed-memory resources for one device.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reservations {
    /// Physical bus addressing policy.
    pub bus: Bus,
    /// Reserved firmware DDR physical extent.
    pub host_ddr: Reservation,
    /// Resolved DT mode-specific address or hardware-profile BDF offset.
    pub bdf_address: NonZeroU64,
    /// Optional M3 dump reservation, also containing hybrid AFC storage.
    pub m3_dump: Option<Reservation>,
    /// Optional shared multi-link global memory reservation.
    pub mlo_global: Option<Reservation>,
}

/// Distinguish firmware address advertisement from APSS-accessible memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Placement {
    /// Advertise a firmware address without granting CPU mapping permission.
    FirmwareOnly {
        /// Firmware-owned physical base address.
        address: NonZeroU64,
    },
    /// Host-accessible physical extent; mapping remains a platform operation.
    HostMapped(Span),
    /// Shared multi-link allocation whose host extent may be clipped.
    SharedMlo {
        /// Shared allocation index in firmware request order.
        slot: u8,
        /// Host-accessible extent of the shared allocation.
        span: Span,
    },
    /// Firmware receives address zero (cold-boot CAL or unsupported AFC).
    Unavailable,
    /// The fixed-memory profile does not grant this type, matching patch 701.
    Unsupported,
}

/// One validated request record with its physical placement decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry<'a> {
    /// Original requested logical extent and security subregions.
    pub request: MemorySegment<'a>,
    /// Placement selected from the resolved physical reservations.
    pub placement: Placement,
}

impl Entry<'_> {
    /// QMI advertisement retains the original logical size, even for MLO.
    #[must_use = "publish only the firmware grant associated with this placement"]
    pub const fn grant(self) -> Option<MemoryGrant> {
        let address = match self.placement {
            Placement::FirmwareOnly { address } => address.get(),
            Placement::HostMapped(span) | Placement::SharedMlo { span, .. } => span.address.get(),
            Placement::Unavailable => 0,
            Placement::Unsupported => return None,
        };
        Some(MemoryGrant {
            address,
            size: self.request.size,
            kind: self.request.kind,
            restore: 0,
        })
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Cursor {
    ddr_offset: u64,
    mlo_offset: u64,
    mlo_slot: u8,
}

impl Cursor {
    fn place(
        &mut self,
        segment: MemorySegment<'_>,
        regions: Reservations,
    ) -> Result<Placement, Error> {
        let kind = segment.kind;
        // Unknown types are not assigned an address by the fixed profile.
        if !matches!(
            kind,
            MemoryType::DDR
                | MemoryType::BDF
                | MemoryType::CAL
                | MemoryType::M3
                | MemoryType::AFC
                | MemoryType::MLO_GLOBAL
        ) {
            return Ok(Placement::Unsupported);
        }
        if kind == MemoryType::CAL || (kind == MemoryType::AFC && regions.bus != Bus::HybridQ6) {
            return Ok(Placement::Unavailable);
        }
        let size = NonZeroU32::new(segment.size).ok_or(Error::EmptySegment(kind))?;
        let span = match kind {
            MemoryType::DDR => {
                let span = regions.host_ddr.exact(self.ddr_offset, size, kind)?;
                self.ddr_offset += u64::from(size.get());
                span
            }
            MemoryType::BDF => {
                let offset = regions
                    .bdf_address
                    .get()
                    .checked_sub(regions.host_ddr.base.get())
                    .ok_or(Error::OutsideReservation(kind))?;
                regions.host_ddr.exact(offset, size, kind)?
            }
            MemoryType::M3 => regions
                .m3_dump
                .ok_or(Error::MissingReservation(kind))?
                .exact(0, size, kind)?,
            MemoryType::AFC => {
                if size.get() > AFC_MAX_SIZE {
                    return Err(Error::AfcTooLarge);
                }
                regions
                    .m3_dump
                    .ok_or(Error::MissingReservation(kind))?
                    .exact(AFC_OFFSET, size, kind)?
            }
            MemoryType::MLO_GLOBAL => {
                let span = regions
                    .mlo_global
                    .ok_or(Error::MissingReservation(kind))?
                    .clipped(self.mlo_offset, size, kind)?;
                let slot = self.mlo_slot;
                self.mlo_offset += u64::from(size.get());
                self.mlo_slot += 1;
                return Ok(Placement::SharedMlo { slot, span });
            }
            _ => return Ok(Placement::Unsupported),
        };
        if regions.bus == Bus::HybridQ6 && matches!(kind, MemoryType::DDR | MemoryType::BDF) {
            Ok(Placement::FirmwareOnly {
                address: span.address,
            })
        } else {
            Ok(Placement::HostMapped(span))
        }
    }
}

/// Immutable plan whose complete request has passed reservation validation.
///
/// The actual allocator must still establish permissions and ownership before
/// mapping or clearing any range. Original secure-subregion fields remain
/// available on each entry; this geometry check does not interpret them.
#[derive(Clone, Copy, Debug)]
pub struct FixedLayout<'a> {
    request: MemoryRequest<'a>,
    regions: Reservations,
}

impl<'a> FixedLayout<'a> {
    /// Validate every placement before exposing the plan.
    ///
    /// # Errors
    /// Rejects missing or undersized reservations, overflowing addresses and
    /// invalid host-visible sizes. Unsupported types remain explicit entries.
    pub fn new(request: MemoryRequest<'a>, regions: Reservations) -> Result<Self, Error> {
        let plan = Self { request, regions };
        plan.entries().try_for_each(|entry| entry.map(|_| ()))?;
        Ok(plan)
    }

    /// Original request from which the complete plan was validated.
    #[must_use = "compare the layout with its exact firmware request"]
    pub const fn request(self) -> MemoryRequest<'a> {
        self.request
    }

    /// Reconstruct the validated placement decisions in firmware order.
    #[must_use = "consume the validated placements in firmware request order"]
    pub fn entries(self) -> impl Iterator<Item = Result<Entry<'a>, Error>> {
        let mut cursor = Cursor::default();
        self.request.segments().map(move |request| {
            let placement = cursor.place(request, self.regions)?;
            Ok(Entry { request, placement })
        })
    }

    /// Check the exact shared logical and physical layout across group devices.
    ///
    /// A nonparticipating device is not compared by the group owner; this
    /// method compares all shared entries, including count and slot ordering.
    ///
    /// # Errors
    /// Propagates any failure while traversing the validated layouts.
    pub fn same_mlo_layout(self, partner: Self) -> Result<bool, Error> {
        fn signature(
            plan: FixedLayout<'_>,
        ) -> impl Iterator<Item = Result<(u8, Span, u32), Error>> {
            plan.entries().filter_map(|entry| {
                entry
                    .map(|entry| {
                        if let Placement::SharedMlo { slot, span } = entry.placement {
                            Some((slot, span, entry.request.size))
                        } else {
                            None
                        }
                    })
                    .transpose()
            })
        }
        let mut left = signature(self);
        let mut right = signature(partner);
        loop {
            let a = left.next().transpose()?;
            let b = right.next().transpose()?;
            if a != b {
                return Ok(false);
            }
            if a.is_none() {
                return Ok(true);
            }
        }
    }
}
