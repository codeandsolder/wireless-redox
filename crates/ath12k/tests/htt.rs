// SPDX-License-Identifier: GPL-2.0-only

use wireless_ath12k::htt::{
    self, Addresses, Direction, Error, Event, Geometry, Interrupt, MetadataVersion, MloPeerMap,
    PeerHardware, PeerMap, Prefetch, RingId, RingSetup, Role, Route, Swaps, Version,
};

#[test]
fn version_and_peer_wire_fields() -> Result<(), Error> {
    assert_eq!(MetadataVersion::V1.request(), [0, 0, 0, 0, 5, 4, 1, 0]);
    assert_eq!(MetadataVersion::V2.request(), [0, 0, 0, 0, 5, 4, 2, 0]);
    for major in 0..=u8::MAX {
        for minor in 0..=u8::MAX {
            let bytes = [0, minor, major, 0];
            let version = Version { major, minor };
            assert_eq!(Event::parse(&bytes)?, Event::Version(version));
            assert_eq!(version.supported(), major == 3);
        }
    }
    let mut bytes = [
        3, 7, 0x34, 0x12, 1, 2, 3, 4, 5, 6, 0x78, 0x56, 0xbc, 0x9a, 0xf0, 0xde,
    ];
    let peer = PeerMap {
        vdev: 7,
        peer: 0x1234,
        address: [1, 2, 3, 4, 5, 6],
        hardware: None,
    };
    assert_eq!(Event::parse(&bytes[..12])?, Event::LinkMap(peer));
    for n in 0..12 {
        assert_eq!(Event::parse(&bytes[..n]), Err(Error::Truncated));
    }
    bytes[0] = 0x1e;
    assert_eq!(
        Event::parse(&bytes)?,
        Event::LinkMap(PeerMap {
            hardware: Some(PeerHardware {
                hardware_peer: 0x5678,
                ast_hash: 0x9abc
            }),
            ..peer
        })
    );
    for n in 0..16 {
        assert_eq!(Event::parse(&bytes[..n]), Err(Error::Truncated));
    }
    bytes[0] = 0x2b;
    assert_eq!(
        Event::parse(&bytes)?,
        Event::LinkMap(PeerMap {
            hardware: Some(PeerHardware {
                hardware_peer: 0x9abc,
                ast_hash: 0xdef0
            }),
            ..peer
        })
    );
    for n in 0..16 {
        assert_eq!(Event::parse(&bytes[..n]), Err(Error::Truncated));
    }
    for id in [4, 0x1f] {
        assert_eq!(
            Event::parse(&[id, 0, 0x34, 0x12])?,
            Event::LinkUnmap { peer: 0x1234 }
        );
    }
    let mut mlo = [0; 32];
    mlo[..10].copy_from_slice(&[0x29, 0x34, 0x12, 0, 1, 2, 3, 4, 5, 6]);
    assert_eq!(
        Event::parse(&mlo)?,
        Event::MloMap(MloPeerMap {
            firmware_id: 0x1234,
            address: [1, 2, 3, 4, 5, 6]
        })
    );
    for n in 0..32 {
        assert_eq!(Event::parse(&mlo[..n]), Err(Error::Truncated));
    }
    let unknown = [0xff, 1, 2, 3, 4];
    assert_eq!(
        Event::parse(&unknown)?,
        Event::Unknown {
            id: 0xff,
            bytes: &unknown
        }
    );
    Ok(())
}

#[test]
fn every_route_and_mac_field() -> Result<(), Error> {
    for (role, id, direction) in [
        (
            Role::RxBuffer,
            RingId::RxHostBuffer,
            Direction::SoftwareToHardware,
        ),
        (
            Role::FirmwareRefill,
            RingId::Host1ToFirmwareRxBuffer,
            Direction::SoftwareToSoftware,
        ),
        (
            Role::RxDestination,
            RingId::RxNonMonitorDestination,
            Direction::HardwareToSoftware,
        ),
        (
            Role::MonitorBuffer,
            RingId::RxMonitorHostBuffer,
            Direction::SoftwareToHardware,
        ),
        (
            Role::MonitorStatus,
            RingId::RxMonitorStatus,
            Direction::SoftwareToHardware,
        ),
        (
            Role::MonitorDestination,
            RingId::RxMonitorHostDestination,
            Direction::HardwareToSoftware,
        ),
        (
            Role::MonitorDescriptor,
            RingId::RxMonitorDescriptor,
            Direction::SoftwareToHardware,
        ),
    ] {
        for mac in 0..=u8::MAX {
            let result = Route::lmac(role, mac);
            if mac == 255 && direction != Direction::SoftwareToSoftware {
                assert_eq!(result, Err(Error::InvalidMacId));
            } else {
                assert_eq!(
                    result?,
                    Route {
                        id,
                        direction,
                        pdev: if direction == Direction::SoftwareToSoftware {
                            mac
                        } else {
                            mac + 1
                        }
                    }
                );
            }
        }
    }
    Ok(())
}

#[test]
fn geometry_all_entry_widths_and_maximums() -> Result<(), Error> {
    for words in 1..=255_u32 {
        let entries = u32::from(u16::MAX) / words;
        let geom = Geometry::new(entries, words * 4)?;
        assert_eq!(u32::from(geom.entries().get()), entries);
        assert_eq!(u32::from(geom.entry_bytes()), words * 4);
        assert_eq!(
            Geometry::new(entries + 1, words * 4),
            Err(Error::InvalidRingSize)
        );
    }
    for bytes in [0, 1, 2, 3, 5, 1021, 1024, u32::MAX] {
        assert_eq!(Geometry::new(1, bytes), Err(Error::InvalidEntrySize));
    }
    assert_eq!(Geometry::new(0, 4), Err(Error::InvalidRingSize));
    Ok(())
}

fn setup() -> Result<RingSetup, Error> {
    Ok(RingSetup {
        route: Route::lmac(Role::RxBuffer, 2)?,
        geometry: Geometry::new(1024, 16)?,
        addresses: Addresses {
            ring: 0x0123_4567_89ab_cdec,
            head: 0x1111_2222_3333_4444,
            tail: 0xaaaa_bbbb_cccc_dddc,
            msi: 0x1111_0000_1111_0000,
            msi_data: 0x1234_5678,
        },
        swaps: Swaps {
            msi: true,
            host_firmware: true,
            tlv: true,
        },
        interrupt: Interrupt {
            batch_entries: 16,
            timer_us: 37,
            level: true,
            low_threshold: Some(32),
            prefetch: Prefetch::Us8,
            response_required: true,
        },
    })
}

#[test]
fn exact_ring_wire_and_boundaries() -> Result<(), Error> {
    let setup = setup()?;
    let encoded = setup.encode()?;
    let expected = [
        0x0100_030b_u32,
        0x89ab_cdec,
        0x0123_4567,
        0x3a04_1000,
        0x3333_4444,
        0x1111_2222,
        0xcccc_dddc,
        0xaaaa_bbbb,
        0x1111_0000,
        0x1111_0000,
        0x1234_5678,
        0x0004_8040,
        0x000b_0080,
    ];
    assert_eq!(
        encoded
            .as_chunks::<4>()
            .0
            .iter()
            .copied()
            .map(u32::from_le_bytes)
            .collect::<Vec<_>>(),
        expected
    );
    let mut invalid = setup;
    invalid.interrupt.batch_entries = 8192;
    assert_eq!(invalid.encode(), Err(Error::InvalidBatchThreshold));
    invalid = setup;
    invalid.interrupt.timer_us = 524_288;
    assert_eq!(invalid.encode(), Err(Error::InvalidTimerThreshold));
    invalid.interrupt.timer_us = 524_287;
    assert!(invalid.encode().is_ok());
    invalid = setup;
    invalid.interrupt.low_threshold = Some(1025);
    assert_eq!(invalid.encode(), Err(Error::InvalidLowThreshold));
    invalid = setup;
    invalid.addresses.head += 1;
    assert_eq!(invalid.encode(), Err(Error::UnalignedAddress));
    Ok(())
}

#[test]
fn low_watermark_uses_word_units_for_every_descriptor_stride() -> Result<(), Error> {
    for words in 1..=255_u32 {
        let entries = u32::from(u16::MAX) / words;
        let mut ring = setup()?;
        ring.geometry = Geometry::new(entries, words * 4)?;
        ring.interrupt.batch_entries = 0;
        for threshold in [0, entries / 8, entries] {
            ring.interrupt.low_threshold =
                Some(u16::try_from(threshold).map_err(|_| Error::InvalidLowThreshold)?);
            let wire = ring.encode()?;
            assert_eq!(
                u32::from(u16::from_le_bytes([wire[48], wire[49]])),
                threshold * words
            );
            assert_eq!(&wire[50..], &[0x0b, 0]);
        }
        ring.interrupt.low_threshold = None;
        let wire = ring.encode()?;
        assert_eq!(&wire[48..], &[0, 0, 0x0b, 0]);
    }
    Ok(())
}

#[test]
fn ppdu_stats_mask() -> Result<(), Error> {
    for mask in 0..128 {
        for soc in [false, true] {
            assert_eq!(
                htt::ppdu_stats_request(mask, soc, 0xabcd)?,
                [0x11, (mask << 1) | u8::from(soc), 0xcd, 0xab]
            );
        }
    }
    for mask in 128..=u8::MAX {
        assert_eq!(
            htt::ppdu_stats_request(mask, false, 0),
            Err(Error::InvalidPdevMask)
        );
    }
    Ok(())
}

#[test]
fn rx_filter_checks_field_widths_without_truncating() -> Result<(), Error> {
    let filter = htt::RxFilter {
        route: Route::lmac(Role::RxBuffer, 0)?,
        swaps: Swaps::default(),
        buffer_bytes: u16::MAX,
        capture_lengths: [7; 3],
        packet_flags: [u32::MAX; 4],
        tlvs: u32::MAX,
        offsets: Some(htt::RxOffsets {
            packet: u16::MAX,
            header: u16::MAX,
            mpdu_end: u16::MAX,
            mpdu_start: u16::MAX,
            msdu_end: u16::MAX,
            msdu_start: u16::MAX,
            attention: u16::MAX,
        }),
        compact: Some(htt::CompactMasks {
            mpdu_start: u16::MAX,
            mpdu_end: 7,
            msdu_end: 0x0001_ffff,
        }),
        drop_threshold: Some(1023),
        logs: [true; 3],
        packet_tlv_offset: Some(0x3fff),
        monitor_enabled: true,
    };
    assert_eq!(filter.encode()?.len(), 68);
    for invalid in [
        htt::RxFilter {
            buffer_bytes: 0,
            ..filter
        },
        htt::RxFilter {
            capture_lengths: [8, 0, 0],
            ..filter
        },
        htt::RxFilter {
            drop_threshold: Some(1024),
            ..filter
        },
        htt::RxFilter {
            packet_tlv_offset: Some(0x4000),
            ..filter
        },
        htt::RxFilter {
            compact: Some(htt::CompactMasks {
                mpdu_start: 0,
                mpdu_end: 0,
                msdu_end: 1,
            }),
            ..filter
        },
        htt::RxFilter {
            compact: Some(htt::CompactMasks {
                mpdu_start: 1,
                mpdu_end: 8,
                msdu_end: 1,
            }),
            ..filter
        },
        htt::RxFilter {
            compact: Some(htt::CompactMasks {
                mpdu_start: 1,
                mpdu_end: 0,
                msdu_end: 0,
            }),
            ..filter
        },
        htt::RxFilter {
            compact: Some(htt::CompactMasks {
                mpdu_start: 1,
                mpdu_end: 0,
                msdu_end: 0x0002_0000,
            }),
            ..filter
        },
    ] {
        assert_eq!(invalid.encode(), Err(Error::InvalidFilter));
    }
    Ok(())
}

#[test]
fn monitor_destination_profiles_keep_full_dma_extent_and_independent_filters() -> Result<(), Error>
{
    use htt::MonitorFilter;
    for mac in 0..u8::MAX {
        let route = Route::lmac(Role::MonitorDestination, mac)?;
        for flags in 0..4 {
            let swaps = Swaps {
                msi: flags & 1 != 0,
                tlv: flags & 2 != 0,
                host_firmware: false,
            };
            let header = 0x000c_000c_u32
                | (u32::from(route.pdev) << 8)
                | (u32::from(swaps.msi) << 24)
                | (u32::from(swaps.tlv) << 25);
            for (mode, expected) in [
                (
                    MonitorFilter::Status,
                    [
                        header | 0x1000_0000,
                        2048,
                        0x0904_9249,
                        0x1249,
                        0x0920_0000,
                        0x0124_9249,
                        0x3201,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ],
                ),
                (
                    MonitorFilter::Capture,
                    [
                        header | 0x1800_0000,
                        0x01ff_0800,
                        0x2db6_db6d,
                        0x0002_db6d,
                        0x2db6_db6d,
                        0x05b6_db6d,
                        0x3f7f,
                        0,
                        0,
                        0,
                        0,
                        0x000e_0020,
                        0,
                        0,
                        0,
                        0,
                        3,
                    ],
                ),
                (
                    MonitorFilter::Disabled,
                    [header, 2048, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                ),
            ] {
                let wire = mode.encode(route, swaps)?;
                assert_eq!(
                    wire.as_chunks::<4>()
                        .0
                        .iter()
                        .copied()
                        .map(u32::from_le_bytes)
                        .collect::<Vec<_>>(),
                    expected
                );
            }
        }
    }
    let valid = Route::lmac(Role::MonitorDestination, 0)?;
    for invalid in [
        Route {
            id: RingId::RxMonitorHostBuffer,
            ..valid
        },
        Route {
            direction: Direction::SoftwareToHardware,
            ..valid
        },
        Route { pdev: 0, ..valid },
    ] {
        for mode in [
            MonitorFilter::Status,
            MonitorFilter::Capture,
            MonitorFilter::Disabled,
        ] {
            assert_eq!(
                mode.encode(invalid, Swaps::default()),
                Err(Error::InvalidFilter)
            );
        }
    }
    Ok(())
}

#[test]
fn ppdu_envelope_is_a_known_event_without_assuming_tlv_profile() -> Result<(), Error> {
    use wireless_ath12k::ppdu_telemetry::{self, Header};
    // A valid envelope with an undersized rate record: dispatch framing,
    // but do not claim the typed firmware rate record has been qualified.
    let bytes = [
        0x1d, 0x09, 8, 0, 0x78, 0x56, 0x34, 0x12, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0x40, 0, 0, 1, 2, 3,
        4, 0xbb,
    ];
    let Event::Ppdu(framing) = Event::parse(&bytes)? else {
        return Err(Error::Truncated);
    };
    assert_eq!(
        framing.header,
        Header {
            info: 0x0008_091d,
            ppdu: 0x1234_5678,
            timestamp_us: 1,
            reserved: 0,
        }
    );
    assert_eq!(framing.payload, &bytes[16..24]);
    assert_eq!(framing.trailing, &[0xbb]);
    for cut in 1..24 {
        assert_eq!(
            Event::parse(&bytes[..cut]),
            Err(Error::Ppdu(ppdu_telemetry::Error::Truncated))
        );
    }
    Ok(())
}
