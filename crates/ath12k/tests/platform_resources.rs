// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ath12k::{
    ce_hw::Chip,
    firmware_memory::{self, Bus, Reservation, Span},
    platform_resources::{self, Direct, Error, Fixed, Memory},
    wmi_init::MemoryProfile,
};

fn memory(chip: Chip) -> Result<Memory, Error> {
    let (ddr, ddr_size, m3) = match chip {
        Chip::Ipq5332 => (0x4a90_0000, 0x210_0000, 0x4ca0_0000),
        Chip::Qcn6432 => (0x4ce0_0000, 0xe0_0000, 0x4dc0_0000),
    };
    Ok(Memory {
        ddr: Reservation::new(ddr, ddr_size).map_err(|_| Error::Extent)?,
        m3: Some(Reservation::new(m3, 0x10_0000).map_err(|_| Error::Extent)?),
        mlo: Some(Reservation::new(0x4e00_0000, 0x90_0000).map_err(|_| Error::Extent)?),
    })
}

#[test]
fn actual_wave7_resources() -> Result<(), Error> {
    let direct = Direct::new(Chip::Ipq5332, 0xc00_0000, 0x100_0000)?;
    assert_eq!(direct.ce.span().address.get(), 0x74_0000);
    assert_eq!(direct.ce.span().size.get(), 0x10_0000);
    let ipq = Fixed::new(Chip::Ipq5332, 2, memory(Chip::Ipq5332)?, Some(0x4bd0_0000))?;
    assert_eq!(ipq.profile, MemoryProfile::Low256);
    assert_eq!(ipq.reservations.bdf_address.get(), 0x4bd0_0000);
    assert_eq!(ipq.reservations.bus, Bus::OtherFixed);
    let qcn = Fixed::new(Chip::Qcn6432, 2, memory(Chip::Qcn6432)?, Some(0x4ce0_0000))?;
    assert_eq!(qcn.reservations.bus, Bus::HybridQ6);
    assert_eq!(qcn.reservations.bdf_address.get(), 0x4ce0_0000);
    Ok(())
}

#[test]
fn absent_bdf_property_uses_physical_chip_offset() -> Result<(), Error> {
    let ipq = Fixed::new(Chip::Ipq5332, 0, memory(Chip::Ipq5332)?, None)?;
    assert_eq!(ipq.reservations.bdf_address.get(), 0x4c30_0000);
    let qcn = Fixed::new(Chip::Qcn6432, 1, memory(Chip::Qcn6432)?, None)?;
    assert_eq!(qcn.profile, MemoryProfile::Low512);
    assert_eq!(qcn.reservations.bdf_address.get(), 0x4ce0_0000);
    Ok(())
}

#[test]
fn malformed_platform_cannot_grant_memory_or_claim_registers() -> Result<(), Error> {
    assert_eq!(
        Direct::new(Chip::Ipq5332, 0x74_0000, 0x100_0000),
        Err(Error::Overlap)
    );
    assert_eq!(
        Direct::new(Chip::Ipq5332, 0xc00_0000, 0x10_0000),
        Err(Error::Extent)
    );
    assert_eq!(
        Direct::new(Chip::Qcn6432, 0xc00_0000, 0x100_0000),
        Err(Error::Chip)
    );
    let mut ranges = memory(Chip::Ipq5332)?;
    assert_eq!(
        Fixed::new(Chip::Ipq5332, 3, ranges, None),
        Err(Error::MemoryMode)
    );
    assert_eq!(
        Fixed::new(Chip::Ipq5332, 2, ranges, Some(0x4ca0_0000)),
        Err(Error::Bdf)
    );
    ranges.mlo = ranges.m3;
    assert_eq!(
        Fixed::new(Chip::Ipq5332, 2, ranges, None),
        Err(Error::Overlap)
    );
    assert_eq!(
        Reservation::new(u64::MAX, 1),
        Err(firmware_memory::Error::AddressOverflow)
    );
    let span = Span {
        address: NonZeroU64::MIN,
        size: NonZeroU32::MIN,
    };
    assert_eq!(
        platform_resources::hybrid(Chip::Qcn6432, span),
        Err(Error::Extent)
    );
    let span = Span {
        address: NonZeroU64::new(0x6000_0000).ok_or(Error::Extent)?,
        size: NonZeroU32::new(0x20_0000).ok_or(Error::Extent)?,
    };
    assert_eq!(
        platform_resources::hybrid(Chip::Qcn6432, span)?.span(),
        span
    );
    Ok(())
}

#[test]
fn original_wave7_pair_shares_only_the_exact_mlo_reservation() -> Result<(), Error> {
    let ipq = Fixed::new(Chip::Ipq5332, 2, memory(Chip::Ipq5332)?, Some(0x4bd0_0000))?;
    let qcn = Fixed::new(Chip::Qcn6432, 2, memory(Chip::Qcn6432)?, Some(0x4ce0_0000))?;
    assert_eq!(ipq.check_peer(qcn), Ok(()));
    assert_eq!(qcn.check_peer(ipq), Ok(()));

    let mut other = memory(Chip::Qcn6432)?;
    // Both individual owners are valid. Only the complete physical group
    // reveals that this companion DDR would overwrite the integrated radio.
    other.ddr = Reservation::new(0x4bd0_0000, 0x10_0000).map_err(|_| Error::Extent)?;
    let alias = Fixed::new(Chip::Qcn6432, 2, other, None)?;
    assert_eq!(ipq.check_peer(alias), Err(Error::Overlap));
    assert_eq!(alias.check_peer(ipq), Err(Error::Overlap));

    let mut other = memory(Chip::Qcn6432)?;
    other.m3 = Some(Reservation::new(0x4e00_0000, 0x10_0000).map_err(|_| Error::Extent)?);
    other.mlo = None;
    let alias = Fixed::new(Chip::Qcn6432, 2, other, None)?;
    assert_eq!(ipq.check_peer(alias), Err(Error::Overlap));
    assert_eq!(alias.check_peer(ipq), Err(Error::Overlap));

    let mut other = memory(Chip::Qcn6432)?;
    for (base, size) in [
        (0x4e00_0000, 0x80_0000),
        (0x4e10_0000, 0x80_0000),
        (0x4f00_0000, 0x90_0000),
    ] {
        other.mlo = Some(Reservation::new(base, size).map_err(|_| Error::Extent)?);
        let different = Fixed::new(Chip::Qcn6432, 2, other, None)?;
        assert_eq!(ipq.check_peer(different), Err(Error::SharedReservation));
        assert_eq!(different.check_peer(ipq), Err(Error::SharedReservation));
    }
    other.mlo = None;
    let non_mlo = Fixed::new(Chip::Qcn6432, 2, other, None)?;
    assert_eq!(ipq.check_peer(non_mlo), Ok(()));
    assert_eq!(non_mlo.check_peer(ipq), Ok(()));
    Ok(())
}
