// SPDX-License-Identifier: GPL-2.0-only
use std::num::{NonZeroU32, NonZeroU64};

use wireless_ath12k::{
    firmware_memory::{Bus, Error, FixedLayout, Placement, Reservation, Reservations, Span},
    qmi::{Datagram, Header, Kind, MemoryRequest, MemoryType, MessageId},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn region(base: u64, size: u64) -> Result<Reservation, Box<dyn std::error::Error>> {
    Reservation::new(base, size).map_err(|e| format!("{e:?}").into())
}

fn config() -> Result<Reservations, Box<dyn std::error::Error>> {
    Ok(Reservations {
        bus: Bus::HybridQ6,
        host_ddr: region(0x8000_0000, 0x0200_0000)?,
        bdf_address: NonZeroU64::new(0x81f0_0000).ok_or("BDF")?,
        m3_dump: Some(region(0x9000_0000, 0x0010_0000)?),
        mlo_global: Some(region(0xa000_0000, 9 * 1024 * 1024)?),
    })
}

type Segment<'a> = (MemoryType, u32, &'a [(u64, u32, u8)]);

fn payload(entries: &[(MemoryType, u32)]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let segments: Vec<Segment<'_>> = entries
        .iter()
        .map(|&(kind, size)| (kind, size, &[][..]))
        .collect();
    with_subregions(&segments)
}

fn with_subregions(entries: &[Segment<'_>]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let len = u16::try_from(
        1 + entries
            .iter()
            .map(|entry| 9 + entry.2.len() * 13)
            .sum::<usize>(),
    )?;
    let [l0, l1] = len.to_le_bytes();
    let mut bytes = vec![1, l0, l1, u8::try_from(entries.len())?];
    for &(kind, size, subregions) in entries {
        bytes.extend(size.to_le_bytes());
        bytes.extend(kind.0.to_le_bytes());
        bytes.push(u8::try_from(subregions.len())?);
        for &(offset, size, secure) in subregions {
            bytes.extend(offset.to_le_bytes());
            bytes.extend(size.to_le_bytes());
            bytes.push(secure);
        }
    }
    Ok(bytes)
}

fn request(bytes: &[u8]) -> Result<MemoryRequest<'_>, Box<dyn std::error::Error>> {
    MemoryRequest::parse(Datagram {
        header: Header {
            kind: Kind::Indication,
            transaction: 0,
            message: MessageId::REQUEST_MEMORY,
        },
        payload: bytes,
    })
    .map_err(|e| format!("{e:?}").into())
}

#[test]
fn wave7_q6_and_mlo_distinguish_logical_from_mapped_extent() -> TestResult {
    let bytes = payload(&[
        (MemoryType::DDR, 4096),
        (MemoryType::DDR, 8192),
        (MemoryType::BDF, 4096),
        (MemoryType::M3, 0x80000),
        (MemoryType::AFC, 8192),
        (MemoryType::CAL, 4096),
        (MemoryType::MLO_GLOBAL, 12 * 1024 * 1024),
        (MemoryType(0x777), 4096),
    ])?;
    let plan = FixedLayout::new(request(&bytes)?, config()?).map_err(|e| format!("{e:?}"))?;
    let entries = plan
        .entries()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(entries.len(), 8);
    assert_eq!(
        entries[0].placement,
        Placement::FirmwareOnly {
            address: NonZeroU64::new(0x8000_0000).ok_or("address")?
        }
    );
    assert_eq!(
        entries[1].placement,
        Placement::FirmwareOnly {
            address: NonZeroU64::new(0x8000_1000).ok_or("address")?
        }
    );
    assert_eq!(
        entries[2].placement,
        Placement::FirmwareOnly {
            address: NonZeroU64::new(0x81f0_0000).ok_or("address")?
        }
    );
    assert_eq!(
        entries[3].placement,
        Placement::HostMapped(Span {
            address: NonZeroU64::new(0x9000_0000).ok_or("address")?,
            size: NonZeroU32::new(0x80000).ok_or("size")?,
        })
    );
    assert_eq!(
        entries[4].placement,
        Placement::HostMapped(Span {
            address: NonZeroU64::new(0x900d_8000).ok_or("address")?,
            size: NonZeroU32::new(8192).ok_or("size")?,
        })
    );
    assert_eq!(entries[5].placement, Placement::Unavailable);
    assert_eq!(entries[5].grant().ok_or("grant")?.address, 0);
    assert_eq!(
        entries[6].placement,
        Placement::SharedMlo {
            slot: 0,
            span: Span {
                address: NonZeroU64::new(0xa000_0000).ok_or("address")?,
                size: NonZeroU32::new(9 * 1024 * 1024).ok_or("size")?,
            }
        }
    );
    assert_eq!(entries[6].grant().ok_or("grant")?.size, 12 * 1024 * 1024);
    assert_eq!(entries[7].placement, Placement::Unsupported);
    assert_eq!(entries[7].grant(), None);
    Ok(())
}

#[test]
fn invalid_full_plan_is_rejected_before_publication() -> TestResult {
    for (requests, error) in [
        (
            vec![(MemoryType::DDR, 0x0200_0000), (MemoryType::DDR, 1)],
            Error::OutsideReservation(MemoryType::DDR),
        ),
        (
            vec![(MemoryType::BDF, 0x0010_0001)],
            Error::OutsideReservation(MemoryType::BDF),
        ),
        (vec![(MemoryType::AFC, 8193)], Error::AfcTooLarge),
        (
            vec![
                (MemoryType::MLO_GLOBAL, 12 * 1024 * 1024),
                (MemoryType::MLO_GLOBAL, 4096),
            ],
            Error::OutsideReservation(MemoryType::MLO_GLOBAL),
        ),
        (
            vec![(MemoryType::M3, 0)],
            Error::EmptySegment(MemoryType::M3),
        ),
    ] {
        let bytes = payload(&requests)?;
        assert_eq!(
            FixedLayout::new(request(&bytes)?, config()?).err(),
            Some(error)
        );
    }
    let bytes = payload(&[(MemoryType::MLO_GLOBAL, 4096)])?;
    let mut regions = config()?;
    regions.mlo_global = None;
    assert_eq!(
        FixedLayout::new(request(&bytes)?, regions).err(),
        Some(Error::MissingReservation(MemoryType::MLO_GLOBAL))
    );
    Ok(())
}

#[test]
fn group_layout_compares_both_extents_and_slot_order() -> TestResult {
    let bytes = payload(&[
        (MemoryType::MLO_GLOBAL, 4096),
        (MemoryType::MLO_GLOBAL, 12 * 1024 * 1024),
    ])?;
    let plan = FixedLayout::new(request(&bytes)?, config()?).map_err(|e| format!("{e:?}"))?;
    let mut regions = config()?;
    regions.bus = Bus::OtherFixed;
    let same = FixedLayout::new(request(&bytes)?, regions).map_err(|e| format!("{e:?}"))?;
    assert!(plan.same_mlo_layout(same).map_err(|e| format!("{e:?}"))?);
    regions.mlo_global = Some(region(0xa000_0000, 8 * 1024 * 1024)?);
    let different_span =
        FixedLayout::new(request(&bytes)?, regions).map_err(|e| format!("{e:?}"))?;
    assert!(
        !plan
            .same_mlo_layout(different_span)
            .map_err(|e| format!("{e:?}"))?
    );
    let bytes = payload(&[
        (MemoryType::MLO_GLOBAL, 4096),
        (MemoryType::MLO_GLOBAL, 11 * 1024 * 1024),
    ])?;
    let different_logical =
        FixedLayout::new(request(&bytes)?, config()?).map_err(|e| format!("{e:?}"))?;
    assert!(
        !plan
            .same_mlo_layout(different_logical)
            .map_err(|e| format!("{e:?}"))?
    );
    Ok(())
}

#[test]
fn other_fixed_bus_keeps_ddr_mapping_but_does_not_grant_afc() -> TestResult {
    let bytes = payload(&[(MemoryType::DDR, 4096), (MemoryType::AFC, 4096)])?;
    let mut regions = config()?;
    regions.bus = Bus::OtherFixed;
    let plan = FixedLayout::new(request(&bytes)?, regions).map_err(|e| format!("{e:?}"))?;
    let entries = plan
        .entries()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{e:?}"))?;
    assert!(matches!(entries[0].placement, Placement::HostMapped(_)));
    assert_eq!(entries[1].placement, Placement::Unavailable);
    Ok(())
}

fn visible(plan: FixedLayout<'_>) -> Result<Vec<(u64, u32)>, Box<dyn std::error::Error>> {
    let mut spans = Vec::new();
    for entry in plan.entries() {
        let windows = entry
            .map_err(|e| format!("{e:?}"))?
            .host_windows()
            .map_err(|e| format!("{e:?}"))?;
        spans.extend(
            windows
                .spans()
                .map(|span| (span.address.get(), span.size.get())),
        );
    }
    Ok(spans)
}

#[test]
fn secure_subregions_form_order_independent_unions() -> TestResult {
    let bytes = with_subregions(&[(
        MemoryType::M3,
        0x10000,
        &[(0x8000, 0x2000, 1), (0x2000, 0x2000, 1)],
    )])?;
    let plan = FixedLayout::new(request(&bytes)?, config()?).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        visible(plan)?,
        [
            (0x9000_0000, 0x2000),
            (0x9000_4000, 0x4000),
            (0x9000_a000, 0x6000)
        ]
    );
    let bytes = with_subregions(&[(
        MemoryType::M3,
        0x10000,
        &[(0x4000, 0x8000, 1), (0x2000, 0x4000, 1)],
    )])?;
    let plan = FixedLayout::new(request(&bytes)?, config()?).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        visible(plan)?,
        [(0x9000_0000, 0x2000), (0x9000_c000, 0x4000)]
    );
    Ok(())
}

#[test]
fn clipped_mlo_windows_and_group_signature() -> TestResult {
    let bytes = with_subregions(&[(
        MemoryType::MLO_GLOBAL,
        12 * 1024 * 1024,
        &[(8 * 1024 * 1024, 3 * 1024 * 1024, 1)],
    )])?;
    let plan = FixedLayout::new(request(&bytes)?, config()?).map_err(|e| format!("{e:?}"))?;
    assert_eq!(visible(plan)?, [(0xa000_0000, 8 * 1024 * 1024)]);
    let entry = plan
        .shared()
        .next()
        .ok_or("missing shared entry")?
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(entry.logical_size, 12 * 1024 * 1024);
    assert_eq!(entry.span.size.get(), 9 * 1024 * 1024);
    let bytes = payload(&[(MemoryType::MLO_GLOBAL, 12 * 1024 * 1024)])?;
    let other = FixedLayout::new(request(&bytes)?, config()?).map_err(|e| format!("{e:?}"))?;
    assert!(!plan.same_mlo_layout(other).map_err(|e| format!("{e:?}"))?);
    Ok(())
}

#[test]
fn rejects_aliases_and_invalid_subregions_before_mapping() -> TestResult {
    let bytes = with_subregions(&[
        (MemoryType::DDR, 0x0200_0000, &[(0x01f0_0000, 4096, 1)]),
        (MemoryType::BDF, 4096, &[]),
    ])?;
    let mut regions = config()?;
    regions.bus = Bus::OtherFixed;
    assert_eq!(
        FixedLayout::new(request(&bytes)?, regions).err(),
        Some(Error::SecureAlias)
    );
    let bytes = with_subregions(&[(MemoryType::M3, 4096, &[(4096, 1, 0)])])?;
    assert_eq!(
        FixedLayout::new(request(&bytes)?, regions).err(),
        Some(Error::Subregion(MemoryType::M3))
    );
    let bytes = with_subregions(&[(MemoryType::DDR, 4096, &[(0, 4096, 1)])])?;
    let plan = FixedLayout::new(request(&bytes)?, config()?).map_err(|e| format!("{e:?}"))?;
    assert_eq!(visible(plan)?, [] as [(u64, u32); 0]);
    Ok(())
}
