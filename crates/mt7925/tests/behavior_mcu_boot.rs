// SPDX-License-Identifier: GPL-2.0-only
//! Independent wire and admission contracts for the MT7925 boot protocols.
//! Layout evidence: mt76 467ae2e3f190baf737e15e318906da0dc7d0ab91,
//! `mt7925/mcu.c`, `mt76_connac_mcu.h`, `mt76_connac_mcu.c` and `mac80211.c`.
//! These fixtures do not execute or generate expectations from a C oracle.

use core::num::{NonZeroU8, NonZeroU64};
use wireless_ieee80211::channel::Band;
use wireless_mt7925::{
    capability::{self, Capabilities},
    firmware::{ImageError, Patch, RamRegion},
    mcu::{Command, Destination, Error as WireError, LegacyKind, Operation, Response, Sequence},
    profile::{BandLimit, Limits, Modes, Profile, Role, Roles, Width},
    session::{Epoch, Error as SessionError, Ingress, Reply, Session},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> Result<T, Box<dyn std::error::Error>> {
    r.map_err(|e| format!("{e:?}").into())
}

#[test]
fn command_lengths_cross_byte_boundaries_without_touching_payload() -> TestResult {
    let seq = Sequence::new(13).ok_or("sequence")?;
    let ext = NonZeroU8::MAX;
    let legacy = Command::Legacy {
        id: 0xfe,
        kind: LegacyKind::Extended {
            id: ext,
            operation: Operation::Set,
        },
        destination: Destination::Accelerator,
    };
    let unified = Command::Unified {
        id: 0xfd,
        operation: Operation::Query,
    };
    // Two independent length fields: complete frame and frame minus the
    // 32-byte hardware TX descriptor. Exercise carries in both fields.
    for (command, size) in [(legacy, 64), (unified, 48)] {
        for (total, hw_len, mcu_len) in [
            (255, [0xff, 0], [0xdf, 0]),
            (256, [0, 1], [0xe0, 0]),
            (287, [0x1f, 1], [0xff, 0]),
            (288, [0x20, 1], [0, 1]),
            (65535, [0xff, 0xff], [0xdf, 0xff]),
        ] {
            let mut buffer = [0xa5; 80];
            assert_eq!(
                checked(command.encode_header(seq, total - size, &mut buffer))?,
                size
            );
            assert_eq!(&buffer[..4], &[hw_len[0], hw_len[1], 0, 0x41]);
            assert_eq!(&buffer[4..8], &[0, 0x40, 0, 0]);
            assert_eq!(&buffer[8..32], &[0; 24]);
            assert_eq!(&buffer[32..34], &mcu_len);
            let descriptor: &[u8] = if size == 64 {
                &[0, 0x80, 0xfe, 0xa0, 1, 13, 0, 0xff, 2, 1]
            } else {
                &[0xfd, 0, 0, 0xa0, 0, 13, 0, 0, 0, 3]
            };
            assert_eq!(&buffer[34..44], descriptor);
            assert!(buffer[44..size].iter().all(|&b| b == 0));
            assert!(buffer[size..].iter().all(|&b| b == 0xa5));
        }
        let mut unchanged = [0xa5; 80];
        assert_eq!(
            command.encode_header(seq, 65536 - size, &mut unchanged),
            Err(WireError::FrameTooLong)
        );
        assert_eq!(unchanged, [0xa5; 80]);
        for short in 0..size {
            assert_eq!(
                command.encode_header(seq, 0, &mut unchanged[..short]),
                Err(WireError::BufferTooShort)
            );
            assert_eq!(unchanged, [0xa5; 80]);
        }
    }
    Ok(())
}

#[test]
fn firmware_ram_download_policy_separates_security_and_host_metadata() {
    // Literal protocol vectors: plain, encrypted AES keys 0..3, scramble,
    // combined modes, and metadata bits which must not leak into the mode.
    for (flags, wire) in [
        (0x00, 0x8000_0000),
        (0x01, 0x8000_0009),
        (0x03, 0x8000_000b),
        (0x05, 0x8000_000d),
        (0x07, 0x8000_000f),
        (0x02, 0x8000_0002),
        (0x04, 0x8000_0004),
        (0x06, 0x8000_0006),
        (0x10, 0x8000_0040),
        (0x11, 0x8000_0049),
        (0x17, 0x8000_004f),
    ] {
        for (metadata, download, entry) in [
            (0x00, true, false),
            (0x20, true, true),
            (0x40, false, false),
            (0x60, false, false),
            (0x88, true, false),
            (0xe8, false, false),
        ] {
            let region = RamRegion {
                address: 0x90_d000,
                features: flags | metadata,
                kind: 2,
                bytes: b"original region",
            };
            assert_eq!(region.mode(), wire);
            assert_eq!(region.downloadable(), download);
            assert_eq!(region.overrides_entry(), entry);
        }
    }
}

fn patch_fixture(security: u32) -> [u8; 165] {
    let mut image = [0; 165];
    // Big endian patch metadata; section payload is opaque and unmodified.
    for (offset, value) in [
        (44, 1_u32),
        (96, 0x0003_0002),
        (100, 160),
        (104, 5),
        (108, 0x90_0100),
        (112, 5),
        (116, security),
    ] {
        image[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    image[160..].copy_from_slice(b"PATCH");
    image
}

#[test]
fn patch_download_modes_never_infer_encryption_from_unrelated_bits() -> TestResult {
    for (security, wire) in [
        (0x0000_0000, 0x8000_0000),
        (0x00ff_ffff, 0x8000_0000),
        (0x0100_0000, 0x8000_0009),
        (0x0100_0001, 0x8000_000b),
        (0x0100_0002, 0x8000_000d),
        (0x0100_0003, 0x8000_000f),
        (0x01ff_fffc, 0x8000_0009),
        (0x01ff_ffff, 0x8000_000f),
        (0x0200_0000, 0x8000_0049),
        (0x02ff_ffff, 0x8000_0049),
        (0xffff_ffff, 0x8000_0000),
    ] {
        let image = patch_fixture(security);
        let patch = checked(Patch::parse(&image))?;
        let mut regions = patch.regions();
        let region = regions.next().ok_or("missing patch region")?;
        assert_eq!(region.mode, wire);
        assert_eq!(region.address, 0x90_0100);
        assert_eq!(region.bytes, b"PATCH");
        assert_eq!(region.bytes.as_ptr(), image[160..].as_ptr());
        assert_eq!(regions.next(), None);
    }
    // Unsupported encryption is rejected before semaphore acquisition;
    // unlike the old driver, it must never silently become plaintext.
    for kind in 3_u32..=255 {
        let image = patch_fixture(kind << 24);
        assert_eq!(Patch::parse(&image), Err(ImageError::UnsupportedMode));
    }
    Ok(())
}

// Captured protocol *shape*, synthetic values. Counted inclusive TLVs are
// deliberately in noncanonical order, including an odd-sized unknown tag.
const NIC: &[u8] = &[
    6, 0, 0, 0, 0x22, 0, 10, 0, 0, 0, 0, 2, 0x34, 0x12, 0x99, 0x99, 5, 0, 0x55, 8, 0, 17, 0, 1, 1,
    1, 3, 2, 0, 1, 1, 1, 1, 3, 1, 1, 7, 0, 10, 0, 2, 0x17, 0x92, 0x50, 0x42, 0x11, 0x20, 0, 12, 0,
    0x20, 0, 0, 0, 0, 0, 0, 0x80, 24, 0, 5, 0, 1,
];
const MAC: [u8; 6] = [2, 0x17, 0x92, 0x50, 0x42, 0x11];
const EPOCH: Epoch = Epoch {
    device: NonZeroU64::MIN,
    generation: NonZeroU64::MIN,
};

fn nic_packet(sequence: u8, event: u8, options: u8) -> Vec<u8> {
    let mut packet = vec![0; 44];
    packet[36..39].copy_from_slice(&[event, sequence, options]);
    packet.extend_from_slice(NIC);
    packet
}

#[test]
fn nic_inventory_requires_matching_published_event_and_fenced_epoch() -> TestResult {
    let mut session = Session::new(EPOCH);
    let mut descriptor = [0; 48];
    assert_eq!(capability::REQUEST, [0, 0, 0, 0, 3, 0, 4, 0]);
    assert_eq!(
        session.prepare(
            capability::COMMAND,
            Reply::UnifiedResult,
            8,
            &mut descriptor
        ),
        Err(SessionError::ReplyPolicy)
    );
    let ticket = checked(session.prepare(
        capability::COMMAND,
        Reply::Event(capability::EVENT),
        capability::REQUEST.len(),
        &mut descriptor,
    ))?;
    assert_eq!(&descriptor[..2], &[56, 0]);
    assert_eq!(&descriptor[32..40], &[24, 0, 0x0e, 0, 0, 0xa0, 0, 1]);
    assert_eq!(descriptor[43], 6); // Event reply, no unified ACK.
    let packet = nic_packet(1, 0x43, 2);
    assert_eq!(
        checked(session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &packet))?,
        Ingress::Unmatched
    );
    checked(session.published(ticket))?;
    assert_eq!(
        checked(session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &nic_packet(1, 1, 2)
        ))?,
        Ingress::Unmatched
    );
    assert_eq!(
        checked(session.receive(
            EPOCH,
            wireless_mt7925::pci::RingKind::RxMcu,
            &nic_packet(2, 0x43, 2)
        ))?,
        Ingress::Unmatched
    );
    let event = nic_packet(1, 0x43, 6);
    assert!(matches!(
        checked(session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &event))?,
        Ingress::Event(_)
    ));
    assert!(!session.is_idle());
    checked(session.fail(ticket))?;
    assert_eq!(
        session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &packet),
        Err(SessionError::RecoveryRequired)
    );
    let next = Epoch {
        generation: NonZeroU64::MIN.saturating_add(1),
        ..EPOCH
    };
    checked(session.restart_after_fence(next))?;
    let owner =
        checked(session.prepare(capability::COMMAND, Reply::Event(0x43), 8, &mut descriptor))?;
    checked(session.published(owner))?;
    assert_eq!(
        session.receive(EPOCH, wireless_mt7925::pci::RingKind::RxMcu, &packet),
        Err(SessionError::WrongEpoch)
    );
    assert_ne!(ticket, owner);
    let Ingress::Completed {
        ticket: completed,
        response: Response::Data(body),
    } = checked(session.receive(next, wireless_mt7925::pci::RingKind::RxMcu, &packet))?
    else {
        return Err("inventory did not complete".into());
    };
    assert_eq!(completed, owner);
    assert_eq!(body.as_ptr(), packet[44..].as_ptr());
    let caps = checked(Capabilities::parse(body))?;
    assert_eq!(caps.unicast_mac(), Some(MAC));
    assert_eq!(caps.chip, Some(0x8000_0000_0000_0020));
    assert_eq!(
        caps.eml.map(|v| (v.flags, v.third_link_band_limit)),
        Some((0x1234, 2))
    );
    assert!(caps.firmware_regulatory());
    assert!(session.is_idle());
    assert_eq!(
        checked(session.receive(next, wireless_mt7925::pci::RingKind::RxMcu, &packet))?,
        Ingress::Unmatched
    );
    Ok(())
}

#[test]
fn malformed_counted_nic_records_never_publish_partial_inventory() -> TestResult {
    let caps = checked(Capabilities::parse(NIC))?;
    assert_eq!(caps.phy.nss(), 2);
    assert!(caps.phy.supports_eht());
    for end in 0..NIC.len() {
        assert!(Capabilities::parse(&NIC[..end]).is_err(), "prefix {end}");
    }
    for count in [0, 1, 5, 7, 255] {
        let mut bytes = NIC.to_vec();
        bytes[0] = count;
        assert_eq!(
            Capabilities::parse(&bytes),
            Err(capability::Error::Geometry)
        );
    }
    // Recognized tags may not overwrite earlier values, even if identical.
    for (tag, start, end) in [
        (0x22, 4, 14),
        (8, 19, 36),
        (7, 36, 46),
        (0x20, 46, 58),
        (24, 58, 63),
    ] {
        let mut bytes = NIC.to_vec();
        bytes[0] = 7;
        bytes.extend_from_slice(&NIC[start..end]);
        assert_eq!(
            Capabilities::parse(&bytes),
            Err(capability::Error::Duplicate(tag))
        );
    }
    // PHY older than HE/EHT: no fabricated capability or optional metadata.
    let minimal = [1, 0, 0, 0, 8, 0, 15, 0, 1, 1, 1, 3, 1, 0, 1, 1, 0, 0, 1];
    let legacy = checked(Capabilities::parse(&minimal))?;
    assert_eq!(legacy.phy.he, None);
    assert_eq!(legacy.phy.eht, None);
    assert!(!legacy.phy.supports_eht());
    assert_eq!(legacy.mac, None);
    assert_eq!(legacy.six_ghz, None);
    assert_eq!(legacy.chip, None);
    assert_eq!(legacy.eml, None);
    assert!(!legacy.supports_band(Band::Ghz5));
    assert!(!legacy.supports_band(Band::Ghz6));
    Ok(())
}

fn profile() -> Result<Profile, Box<dyn std::error::Error>> {
    checked(Profile::new(
        checked(Capabilities::parse(NIC))?,
        Limits {
            roles: Roles::one(Role::Station),
            bands: [Some(BandLimit {
                width: Width::Mhz160,
                modes: Modes::ALL,
                power_dbm: 19,
            }); 3],
            streams: 1,
            random_scan: false,
        },
    ))
}

fn expected_channels(band: Band) -> Vec<(u16, u32)> {
    // Physical primary-channel raster, not a regulatory grant. The 5 GHz
    // spectrum gaps and channel 14 exception must not be filled in.
    match band {
        Band::Ghz2 => (1..=13)
            .map(|n| (n, 2_407_000 + u32::from(n) * 5000))
            .chain(core::iter::once((14, 2_484_000)))
            .collect(),
        Band::Ghz5 => [36..=64, 100..=144, 149..=177]
            .into_iter()
            .flat_map(|group| group.step_by(4))
            .map(|n| (n, 5_000_000 + u32::from(n) * 5000))
            .collect(),
        Band::Ghz6 => (1..=233)
            .step_by(4)
            .map(|n| (n, 5_950_000 + u32::from(n) * 5000))
            .collect(),
        _ => Vec::new(),
    }
}

#[test]
fn published_profile_has_exact_primary_raster_and_rate_units() -> TestResult {
    let profile = profile()?;
    assert_eq!(profile.mac(), MAC);
    assert_eq!(profile.streams(), 1);
    assert_eq!(profile.antenna_mask(), 1);
    assert!(!profile.random_scan());
    assert_eq!(
        profile
            .bands()
            .map(wireless_mt7925::profile::BandProfile::band)
            .collect::<Vec<_>>(),
        [Band::Ghz2, Band::Ghz5, Band::Ghz6]
    );
    for band in profile.bands() {
        let channels = band
            .channels()
            .map(|c| {
                assert_eq!(c.band, band.band());
                c.frequency_khz()
                    .map(|khz| (c.number, khz))
                    .ok_or("invalid channel")
            })
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(channels, expected_channels(band.band()));
        let rates = band.rates().iter().map(|r| r.bitrate).collect::<Vec<_>>();
        let mut expected = Vec::new();
        if band.band() == Band::Ghz2 {
            expected.extend([10, 20, 55, 110]);
        }
        expected.extend([60, 90, 120, 180, 240, 360, 480, 540]);
        assert_eq!(rates, expected);
        assert_eq!(band.power_dbm(), 19);
        assert!(band.he(Role::Station).is_some());
        assert!(band.he(Role::Ap).is_none());
    }
    Ok(())
}
