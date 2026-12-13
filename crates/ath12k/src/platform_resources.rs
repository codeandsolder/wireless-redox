// SPDX-License-Identifier: GPL-2.0-only
//! Physical Wave 7 platform resource geometry from the bound device tree.
//! Firmware-advertised BARs are separate from host-owned DDR reservations.

use core::num::{NonZeroU32, NonZeroU64};

use crate::{
    ce_hw::Chip,
    firmware_memory::{Bus, Reservation, Reservations, Span},
    mmio,
    wmi_init::MemoryProfile,
};

/// Physical IPQ5332 copy-engine register range, outside the WCSS aperture.
pub const DIRECT_CE_BASE: u64 = 0x74_0000;
/// Byte extent of the separately mapped CE resource.
pub const DIRECT_CE_BYTES: u32 = 0x10_0000;
/// Minimum complete WCSS register aperture.
pub const DIRECT_DEVICE_BYTES: u32 = 0x100_0000;

/// Invalid resource geometry or firmware memory configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Physical extent is empty, misaligned, overflowing or too large.
    Extent,
    /// Two independently owned register or memory apertures overlap.
    Overlap,
    /// Members with shared MLO reservations disagree on the physical range.
    SharedReservation,
    /// Firmware memory mode is unsupported.
    MemoryMode,
    /// BDF address is outside the actual DDR reservation.
    Bdf,
    /// The physical chip does not provide this register arrangement.
    Chip,
}

/// Checked physical register range, not a CPU mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegisterRange {
    span: Span,
}

impl RegisterRange {
    /// Validate the complete physical range.
    /// # Errors
    /// Empty, unaligned, overflowing or oversized range.
    pub fn new(address: u64, bytes: u64) -> Result<Self, Error> {
        if !address.is_multiple_of(4) || !bytes.is_multiple_of(4) {
            return Err(Error::Extent);
        }
        address.checked_add(bytes).ok_or(Error::Extent)?;
        let address = NonZeroU64::new(address).ok_or(Error::Extent)?;
        let size = NonZeroU32::new(u32::try_from(bytes).map_err(|_| Error::Extent)?)
            .ok_or(Error::Extent)?;
        Ok(Self {
            span: Span { address, size },
        })
    }

    /// Exact validated physical extent.
    #[must_use = "claim and map this complete range"]
    pub const fn span(self) -> Span {
        self.span
    }

    const fn overlaps(self, other: Self) -> bool {
        let start = self.span.address.get();
        let other_start = other.span.address.get();
        start < other_start + other.span.size.get() as u64
            && other_start < start + self.span.size.get() as u64
    }
}

/// Direct chip resource geometry including its separate CE aperture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Direct {
    /// Original resource from the platform device.
    pub device: RegisterRange,
    /// Separate CE resource from the physical chip profile.
    pub ce: RegisterRange,
}

impl Direct {
    /// Resolve the native IPQ5332 register geometry.
    /// # Errors
    /// Invalid or undersized resource, or overlap with the separate CE range.
    pub fn new(chip: Chip, address: u64, bytes: u64) -> Result<Self, Error> {
        if chip != Chip::Ipq5332 {
            return Err(Error::Chip);
        }
        if bytes < u64::from(DIRECT_DEVICE_BYTES) {
            return Err(Error::Extent);
        }
        let device = RegisterRange::new(address, bytes)?;
        let ce = RegisterRange::new(DIRECT_CE_BASE, u64::from(DIRECT_CE_BYTES))?;
        if device.overlaps(ce) {
            return Err(Error::Overlap);
        }
        Ok(Self { device, ce })
    }
}

/// Validate the exact BAR obtained from the current QMI response.
/// # Errors
/// Wrong physical chip or invalid BAR extent.
pub fn hybrid(chip: Chip, span: Span) -> Result<RegisterRange, Error> {
    if chip != Chip::Qcn6432 {
        return Err(Error::Chip);
    }
    if span.size.get() != mmio::BAR_BYTES {
        return Err(Error::Extent);
    }
    RegisterRange::new(span.address.get(), u64::from(span.size.get()))
}

/// The named reservations used by the fixed-memory WLFW policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Memory {
    /// Host DDR reservation (firmware-only for the hybrid chip).
    pub ddr: Reservation,
    /// Optional per-device M3 dump and AFC reservation.
    pub m3: Option<Reservation>,
    /// Optional shared MLO reservation.
    pub mlo: Option<Reservation>,
}

/// One validated memory profile, including the mode-specific BDF address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Fixed {
    /// Original QMI memory-mode selector.
    pub mode: u8,
    /// Native datapath sizing profile corresponding to the same mode.
    pub profile: MemoryProfile,
    /// Validated fixed-memory planning input.
    pub reservations: Reservations,
}

impl Fixed {
    /// Validate two original fixed-memory owners before firmware exposure.
    ///
    /// DDR and M3 are private to each member. Only an identical MLO
    /// reservation may be shared; a member without MLO may still
    /// participate in a non-MLO group.
    /// # Errors
    /// Rejects any private alias or inconsistent shared reservation.
    pub fn check_peer(self, peer: Self) -> Result<(), Error> {
        let a = self.reservations;
        let b = peer.reservations;
        for private in [Some(a.host_ddr), a.m3_dump].into_iter().flatten() {
            if [Some(b.host_ddr), b.m3_dump, b.mlo_global]
                .into_iter()
                .flatten()
                .any(|other| private.overlaps(other))
            {
                return Err(Error::Overlap);
            }
        }
        if let Some(shared) = a.mlo_global {
            if [Some(b.host_ddr), b.m3_dump]
                .into_iter()
                .flatten()
                .any(|private| shared.overlaps(private))
            {
                return Err(Error::Overlap);
            }
            if b.mlo_global.is_some_and(|other| other != shared) {
                return Err(Error::SharedReservation);
            }
        }
        Ok(())
    }

    /// Resolve firmware reservations from the physical chip and DT mode.
    /// The BDF fallback is the chip-specific offset from host DDR, only
    /// used when the mode-specific property is absent.
    /// # Errors
    /// Invalid mode, aliasing independent reservations, or invalid BDF.
    pub fn new(chip: Chip, mode: u32, memory: Memory, bdf: Option<u32>) -> Result<Self, Error> {
        let mode = u8::try_from(mode).map_err(|_| Error::MemoryMode)?;
        let profile = MemoryProfile::from_mode(mode).map_err(|_| Error::MemoryMode)?;
        let mut ranges = [Some(memory.ddr), memory.m3, memory.mlo];
        for index in 0..ranges.len() {
            if let Some(range) = ranges[index].take()
                && ranges.iter().flatten().any(|other| range.overlaps(*other))
            {
                return Err(Error::Overlap);
            }
        }
        let fallback = match chip {
            Chip::Ipq5332 => 0x1a0_0000,
            Chip::Qcn6432 => 0,
        };
        let bdf = match bdf {
            Some(address) => u64::from(address),
            None => memory
                .ddr
                .base()
                .get()
                .checked_add(fallback)
                .ok_or(Error::Bdf)?,
        };
        if !memory.ddr.contains(bdf) {
            return Err(Error::Bdf);
        }
        Ok(Self {
            mode,
            profile,
            reservations: Reservations {
                bus: match chip {
                    Chip::Ipq5332 => Bus::OtherFixed,
                    Chip::Qcn6432 => Bus::HybridQ6,
                },
                host_ddr: memory.ddr,
                bdf_address: NonZeroU64::new(bdf).ok_or(Error::Bdf)?,
                m3_dump: memory.m3,
                mlo_global: memory.mlo,
            },
        })
    }
}
