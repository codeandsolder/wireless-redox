// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use std::fmt::Debug;
use wireless_ath12k::{
    cookie::{self, ConversionPage, Cookie, Directory},
    release_layout::WAVE7,
    rx_route::{self, Device, Group, LINKS, Link},
    rx_wire::{
        self, BufferType, ErrorSource, LinkMetadata, MetadataVersion, PhysicalAddress, PushReason,
        ReoDestination, WbmRelease, Window,
    },
    transport::BootIdentity,
};

#[path = "support/routing.rs"]
mod routing_fixture;

fn check<T, E: Debug>(value: Result<T, E>) -> Result<T, String> {
    value.map_err(|error| format!("{error:?}"))
}
fn nz32(value: u32) -> Result<NonZeroU32, String> {
    NonZeroU32::new(value).ok_or_else(|| "zero".to_owned())
}
fn nz64(value: u64) -> Result<NonZeroU64, String> {
    NonZeroU64::new(value).ok_or_else(|| "zero".to_owned())
}
fn boot(device: u64, generation: u64) -> Result<BootIdentity, String> {
    Ok(BootIdentity {
        device: nz64(device)?,
        generation: nz64(generation)?,
    })
}
fn page(index: u16, base: u64) -> Result<ConversionPage, String> {
    check(ConversionPage::new(index, nz64(base)?, nz32(64)?))
}
fn bytes(words: [u32; 8]) -> [u8; 32] {
    let mut result = [0; 32];
    for (chunk, word) in result.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    result
}
const fn split64(value: u64) -> [u32; 2] {
    let [lo0, lo1, lo2, lo3, hi0, hi1, hi2, hi3] = value.to_le_bytes();
    [
        u32::from_le_bytes([lo0, lo1, lo2, lo3]),
        u32::from_le_bytes([hi0, hi1, hi2, hi3]),
    ]
}
fn reo(cookie: Cookie, address: u64, converted: u64, link: u8) -> Result<ReoDestination, String> {
    let refill = check(check(Window::new(address))?.refill(cookie, WAVE7.rx().refill()))?;
    let [low, high] = refill.as_chunks::<4>().0 else {
        return Err("invalid refill".to_owned());
    };
    let [va_low, va_high] = split64(converted);
    check(ReoDestination::parse(&bytes([
        u32::from_le_bytes(*low),
        u32::from_le_bytes(*high),
        0xd800_0002,
        0x1aba_1234,
        0x0000_1235,
        va_low,
        va_high,
        2 | (u32::from(link) << 13),
    ])))
}
fn wbm(
    cookie: Cookie,
    converted: Option<u64>,
    source: ErrorSource,
    reason: u32,
    code: u32,
) -> Result<WbmRelease, String> {
    let source_bits = match source {
        ErrorSource::Rxdma => 1,
        ErrorSource::Reo => 2,
    };
    let reason_bits = match source {
        ErrorSource::Rxdma => (reason << 17) | (code << 19),
        ErrorSource::Reo => (reason << 24) | (code << 26),
    };
    let words = converted.map_or_else(
        || {
            [
                0x0010_0000,
                (cookie.raw() << 12) | (u32::from(WAVE7.rx().release()) << 8) | 0x12,
                source_bits | reason_bits,
                0xd800_0002,
                0x1aba_1234,
                5,
                0,
                0,
            ]
        },
        |address| {
            let [va_low, va_high] = split64(address);
            [
                va_low,
                va_high,
                source_bits | (u32::from(WAVE7.rx().release()) << 9) | (1 << 16) | reason_bits,
                0xd800_0002,
                0x1aba_1234,
                5,
                0x0010_0000,
                cookie.raw() << 8,
            ]
        },
    );
    check(WbmRelease::parse(&bytes(words), WAVE7.rx()))
}

#[test]
fn refill_address_extent_and_every_return_manager() -> Result<(), String> {
    let cookie = check(Cookie::from_raw(0x000f_ffff))?;
    let address = (1u64 << 40) - 2048;
    let window = check(Window::new(address))?;
    for manager in 0..=15 {
        let refill = check(window.refill(cookie, manager))?;
        assert_eq!(&refill[..4], &0xffff_f800u32.to_le_bytes());
        assert_eq!(
            &refill[4..],
            &(0xffff_f0ffu32 | (u32::from(manager) << 8)).to_le_bytes()
        );
    }
    assert_eq!(
        window.refill(cookie, 16),
        Err(rx_wire::Error::InvalidReturnManager)
    );
    for invalid in [address + 1, address + 128, 1u64 << 40, u64::MAX] {
        assert_eq!(Window::new(invalid), Err(rx_wire::Error::InvalidDmaWindow));
    }
    assert!(PhysicalAddress::Full(address).matches(window.address()));
    assert!(PhysicalAddress::Low(0xffff_f800).matches(window.address()));
    assert!(!PhysicalAddress::Full(address - 128).matches(window.address()));
    assert!(!PhysicalAddress::Low(0xffff_f801).matches(window.address()));
    Ok(())
}

#[test]
fn reo_and_both_wbm_overlays_and_metadata_domains() -> Result<(), String> {
    let cookie = check(Cookie::new(44, 511))?;
    let entry = reo(cookie, 0x0012_0010_0000, 0x1234_5678_9abc_def0, 7)?;
    assert_eq!(entry.buffer_type(), BufferType::Msdu);
    assert_eq!(entry.source_link(), 7);
    assert_eq!(entry.buffer().cookie, cookie);
    assert_eq!(entry.buffer().address, 0x0012_0010_0000);
    assert_eq!(entry.converted(), Some(0x1234_5678_9abc_def0));
    assert_eq!(entry.reason(), PushReason::Routing);
    assert_eq!(entry.mpdu().tid(), Some(13));
    assert_eq!(entry.mpdu().msdu_count(), 2);
    assert!(entry.msdu().first() && entry.msdu().continuation() && !entry.msdu().last());
    assert_eq!(entry.msdu().length_field(), 0x246);
    for source in [ErrorSource::Rxdma, ErrorSource::Reo] {
        for reason in 0..4 {
            for code in 0..32 {
                for converted in [None, Some(0xffff_1234_5678_9000)] {
                    let release = wbm(cookie, converted, source, reason, code)?;
                    assert_eq!(release.source(), source);
                    assert_eq!(release.converted(), converted);
                    assert_eq!(release.cookie(), cookie);
                    assert_eq!(release.manager(), WAVE7.rx().release());
                    let expected = match reason {
                        0 => PushReason::Error(
                            u8::try_from(code).map_err(|error| format!("{error:?}"))?,
                        ),
                        1 => PushReason::Routing,
                        2 if source == ErrorSource::Rxdma => PushReason::Flush,
                        other => PushReason::Unknown(
                            u8::try_from(other).map_err(|error| format!("{error:?}"))?,
                        ),
                    };
                    assert_eq!(release.reason(), expected);
                    assert_eq!(
                        release.physical(),
                        if converted.is_some() {
                            PhysicalAddress::Low(0x0010_0000)
                        } else {
                            PhysicalAddress::Full(0x0012_0010_0000)
                        }
                    );
                    assert_eq!(release.mpdu().metadata(), 0x1aba_1234);
                    assert_eq!(release.msdu().raw(), 5);
                }
            }
        }
    }
    for raw in [0, 0x1234_5678, u32::MAX] {
        let v0 = MetadataVersion::V0.decode(raw);
        assert_eq!(u32::from(v0.peer), raw & 0xffff);
        assert_eq!(v0.link, None);
        let v1 = MetadataVersion::V1.decode(raw);
        assert_eq!(u32::from(v1.peer), raw & 0x3fff);
        assert_eq!(u32::from(v1.vdev), (raw >> 16) & 255);
        assert_eq!(
            v1.link,
            Some(LinkMetadata::Logical(((raw >> 14) & 3) as u8))
        );
        let v1a = MetadataVersion::V1A.decode(raw);
        let v1b = MetadataVersion::V1B.decode(raw);
        assert_eq!(v1a.vdev, v1b.vdev);
        assert_eq!(
            v1a.link,
            Some(LinkMetadata::Logical(((raw >> 22) & 15) as u8))
        );
        assert_eq!(
            v1b.link,
            Some(LinkMetadata::Hardware(((raw >> 22) & 15) as u8))
        );
    }
    Ok(())
}

#[test]
fn cross_radio_origin_and_paired_conversion_validation() -> Result<(), String> {
    let a = boot(1, 1)?;
    let b = boot(2, 7)?;
    let pages_a = [page(40, 0x10000)?];
    let pages_b = [page(41, 0x20000)?];
    let dir_a = check(Directory::new(a, pages_a.as_slice()))?;
    let dir_b = check(Directory::new(b, pages_b.as_slice()))?;
    let devices = [
        Device {
            id: 0,
            directory: dir_a.clone(),
        },
        Device {
            id: 1,
            directory: dir_b.clone(),
        },
    ];
    let mut links = [None; LINKS];
    links[2] = Some(Link { device: 0, pdev: 0 });
    links[5] = Some(Link { device: 1, pdev: 1 });
    let group = check(Group::new(
        &check(routing_fixture::inventory(&devices))?,
        devices.clone(),
        links,
    ))?;
    let c = check(Cookie::new(41, 7))?;
    let converted = check(pages_b[0].address(c))?;
    let resolved = check(group.reo(a, reo(c, 0x0010_0000, converted, 5)?))?;
    assert_eq!(
        (
            resolved.origin().device,
            resolved.origin().boot,
            resolved.origin().pdev
        ),
        (1, b, Some(1))
    );
    assert_eq!(resolved.cookie(), c);
    assert_eq!(
        group.reo(a, reo(c, 0x0010_0000, converted, 2)?),
        Err(rx_route::Error::WrongOrigin)
    );
    assert_eq!(
        group.reo(a, reo(c, 0x0010_0000, converted + 64, 5)?),
        Err(rx_route::Error::Conversion(
            cookie::Error::ConversionMismatch
        ))
    );
    assert_eq!(
        group.reo(a, reo(c, 0x0010_0000, 0x10000, 5)?),
        Err(rx_route::Error::Conversion(
            cookie::Error::UnknownConversion
        ))
    );
    assert_eq!(
        group.reo(boot(1, 2)?, reo(c, 0x0010_0000, converted, 5)?),
        Err(rx_route::Error::UnknownRingBoot)
    );
    assert_eq!(
        group.reo(a, reo(c, 0x0010_0000, converted, 7)?),
        Err(rx_route::Error::UnknownLink)
    );
    for address in [None, Some(converted)] {
        let resolved = check(group.wbm(a, wbm(c, address, ErrorSource::Reo, 0, 11)?))?;
        assert_eq!(resolved.origin().boot, b);
        assert_eq!(resolved.origin().link, None);
        assert_eq!(check(group.late_link(resolved.origin(), 5))?.pdev, Some(1));
        assert_eq!(
            group.late_link(resolved.origin(), 2),
            Err(rx_route::Error::WrongOrigin)
        );
    }
    let duplicate = [
        Device {
            id: 0,
            directory: dir_a.clone(),
        },
        Device {
            id: 1,
            directory: dir_a.clone(),
        },
    ];
    assert!(matches!(
        Group::new(group.inventory(), duplicate, links),
        Err(rx_route::Error::DuplicateDevice)
    ));
    let overlapping = check(Directory::new(b, pages_a.as_slice()))?;
    let duplicate = [
        devices[0].clone(),
        Device {
            id: 1,
            directory: overlapping,
        },
    ];
    assert!(matches!(
        Group::new(group.inventory(), duplicate, links),
        Err(rx_route::Error::OverlappingCookiePage)
    ));
    Ok(())
}

#[test]
fn routing_requires_exact_device_inventory_regardless_of_discovery_order() -> Result<(), String> {
    let a = boot(1, 2)?;
    let b = boot(2, 3)?;
    let pages_a = [page(40, 0x10000)?];
    let pages_b = [page(41, 0x20000)?];
    let devices = [
        Device {
            id: 2,
            directory: check(Directory::new(a, pages_a.as_slice()))?,
        },
        Device {
            id: 7,
            directory: check(Directory::new(b, pages_b.as_slice()))?,
        },
    ];
    let physical = check(routing_fixture::inventory(&devices))?;
    let mut links = [None; LINKS];
    links[1] = Some(Link { device: 2, pdev: 0 });
    links[5] = Some(Link { device: 7, pdev: 1 });
    assert!(matches!(
        Group::new(&physical, [devices[0].clone()], links),
        Err(rx_route::Error::InventoryMismatch)
    ));
    let wrong = Device {
        id: 6,
        ..devices[1].clone()
    };
    assert!(matches!(
        Group::new(&physical, [devices[0].clone(), wrong], links),
        Err(rx_route::Error::InventoryMismatch)
    ));
    let stale = Device {
        id: 7,
        directory: check(Directory::new(boot(2, 2)?, pages_b.as_slice()))?,
    };
    assert!(matches!(
        Group::new(&physical, [devices[0].clone(), stale], links),
        Err(rx_route::Error::InventoryMismatch)
    ));
    let group = check(Group::new(
        &physical,
        [devices[1].clone(), devices[0].clone()],
        links,
    ))?;
    assert_eq!(group.inventory(), &physical);
    assert_eq!(group.member(7).ok_or("member")?.directory.boot(), b);
    assert_eq!(group.member(2).ok_or("member")?.directory.boot(), a);
    let c = check(Cookie::new(41, 7))?;
    let converted = check(pages_b[0].address(c))?;
    assert_eq!(
        check(group.reo(a, reo(c, 0x0010_0000, converted, 5)?))?
            .origin()
            .device,
        7
    );
    Ok(())
}

#[test]
fn malformed_ring_entries_cannot_become_packet_owners() -> Result<(), String> {
    let epoch = boot(1, 1)?;
    let pages = [page(0, 0x10000)?];
    let directory = check(Directory::new(epoch, pages.as_slice()))?;
    let devices = [Device { id: 0, directory }];
    let mut links = [None; LINKS];
    links[0] = Some(Link { device: 0, pdev: 0 });
    let group = check(Group::new(
        &check(routing_fixture::inventory(&devices))?,
        devices,
        links,
    ))?;
    for length in 0..32 {
        assert_eq!(
            ReoDestination::parse(&[0; 32][..length]),
            Err(rx_wire::Error::Truncated)
        );
        assert_eq!(
            WbmRelease::parse(&[0; 32][..length], WAVE7.rx()),
            Err(rx_wire::Error::Truncated)
        );
    }
    let mut descriptor = [0; 8];
    descriptor[7] = 1;
    assert_eq!(
        group.reo(epoch, check(ReoDestination::parse(&bytes(descriptor)))?),
        Err(rx_route::Error::LinkDescriptor)
    );
    descriptor[7] = 1 << 8;
    assert_eq!(
        group.reo(epoch, check(ReoDestination::parse(&bytes(descriptor)))?),
        Err(rx_route::Error::InlineCapture)
    );
    descriptor[2] = 1 << 6;
    assert_eq!(
        WbmRelease::parse(&bytes(descriptor), WAVE7.rx()),
        Err(rx_wire::Error::UnexpectedReleaseType)
    );
    descriptor[2] = 0;
    assert_eq!(
        WbmRelease::parse(&bytes(descriptor), WAVE7.rx()),
        Err(rx_wire::Error::UnexpectedReleaseSource)
    );
    descriptor[2] = 1;
    assert_eq!(
        WbmRelease::parse(&bytes(descriptor), WAVE7.rx()),
        Err(rx_wire::Error::InvalidReturnManager)
    );
    Ok(())
}

#[test]
fn wave7_rx_release_manager_does_not_alias_tx_ring_three() -> Result<(), String> {
    use wireless_ath12k::release_layout::QCN9274;
    for converted in [false, true] {
        let cookie = check(Cookie::new(1, 2))?;
        let mut descriptor = [0; 8];
        descriptor[2] = 2;
        if converted {
            descriptor[0] = 0x1000;
            descriptor[2] |= (1 << 16) | (u32::from(WAVE7.rx().release()) << 9);
            descriptor[7] = cookie.raw() << 8;
        } else {
            descriptor[1] = (cookie.raw() << 12) | (u32::from(WAVE7.rx().release()) << 8);
        }
        let wire = bytes(descriptor);
        assert!(WbmRelease::parse(&wire, WAVE7.rx()).is_ok());
        assert_eq!(
            WbmRelease::parse(&wire, QCN9274.rx()),
            Err(rx_wire::Error::InvalidReturnManager)
        );
    }
    Ok(())
}
