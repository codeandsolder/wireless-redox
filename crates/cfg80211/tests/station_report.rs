// SPDX-License-Identifier: GPL-2.0-only
//! Station report ABI and publication behavior, independent of legacy transcripts.
mod report_wire;
use core::num::{NonZeroU32, NonZeroU64};
use report_wire::{Attr, Test, absent, children, exact, one, parse};
use wireless_cfg80211::{
    dispatch::{
        Error,
        replies::{ByteCount, Capability, Counters, Encoding, LinkRate, Station, StationInfo},
    },
    inventory::{
        Authority, FrequencyRange, Generations, Interface, InterfaceRegistration, InterfaceView,
        Link, Profile, Radio, Selector, Wiphy,
        capability::{Common, Role},
    },
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}

fn interfaces() -> Test<[InterfaceView; 2]> {
    let ns = NonZeroU64::MIN;
    let profile = Profile {
        radios: &[Radio {
            id: ns,
            common: Common {
                roles: Role::Station.bit() | Role::Nan.bit(),
                features: 0,
                extended: [0; 4],
                mlo_roles: 0,
                max_links: 1,
                netns: true,
            },
            frequencies: &[FrequencyRange {
                low: 2_400_000,
                high: 2_500_000,
            }],
            combinations: &[],
        }],
        software_roles: 0,
        combinations: &[],
    };
    let mut authority = check(Authority::new(
        Generations::default(),
        [None::<Wiphy<Profile<'_>>>; 1],
        [const { None::<Interface> }; 2],
        [None::<Link>; 1],
    ))?;
    let mut reg = authority.registry();
    let wiphy = check(reg.reserve_wiphy(ns, profile))?;
    check(reg.publish_wiphy(wiphy))?;
    let mut create = |role, ifindex| {
        let id = check(reg.reserve_interface(
            wiphy,
            InterfaceRegistration {
                role,
                address: [2, 0, 0, 0, 0, 1],
                radio: ns,
            },
        ))?;
        if let Some(ifindex) = ifindex {
            check(reg.bind_ifindex(ns, id, ifindex))?;
        }
        check(reg.publish_interface(id))?;
        check(reg.resolve(
            ns,
            Selector {
                wdev: Some(id.wire().get()),
                ..Selector::default()
            },
        ))
    };
    Ok([
        create(Role::Station, NonZeroU32::new(73))?,
        create(Role::Nan, None)?,
    ])
}

const PEER: [u8; 6] = [2, 0x35, 0x74, 0x19, 0x23, 0xfe];
const fn report(interface: InterfaceView, info: StationInfo<'_>) -> Station<'_> {
    Station {
        interface,
        peer: PEER,
        generation: 0xabc0_1234,
        mlo: None,
        info,
    }
}

fn verify_padding(attrs: &[Attr<'_>], pad: u16, long_value: &[u16], align: bool) -> Test {
    for (i, attr) in attrs.iter().enumerate() {
        if attr.kind() == pad {
            assert!(align);
            assert_eq!(attr.raw, pad);
            assert_eq!(attr.payload, []);
            let next = attrs.get(i + 1).ok_or("trailing alignment NLA")?;
            assert!(long_value.contains(&next.kind()));
            assert_eq!(attr.offset % 8, 4);
        }
        if align && long_value.contains(&attr.kind()) {
            assert_eq!(attr.offset % 8, 0, "64-bit payload is not aligned");
        }
    }
    Ok(())
}

fn station_attrs(
    wire: &[u8],
    interface: InterfaceView,
    offset: usize,
    align: bool,
    deleted: bool,
) -> Test<Vec<Attr<'_>>> {
    assert_eq!(
        wire.get(..4),
        Some([if deleted { 20 } else { 19 }, 1, 0, 0].as_slice())
    );
    let attrs = parse(&wire[4..], offset + 20)?;
    if let Some(index) = interface.spec.ifindex {
        exact(&attrs, 3, &index.get().to_ne_bytes())?;
    } else {
        absent(&attrs, 3);
    }
    exact(&attrs, 153, &interface.id.wire().get().to_ne_bytes())?;
    exact(&attrs, 6, &PEER)?;
    exact(&attrs, 46, &0xabc0_1234u32.to_ne_bytes())?;
    verify_padding(&attrs, 229, &[153], align)?;
    assert!(
        attrs
            .iter()
            .all(|a| [3, 153, 6, 46, 21, 229].contains(&a.kind()))
    );
    let station = one(&attrs, 21)?;
    assert_eq!(station.raw, 0x8015);
    let attrs = children(station)?;
    verify_padding(&attrs, 33, &[23, 24, 28, 32, 39, 42], align)?;
    Ok(attrs)
}

#[test]
fn station_identity_and_empty_measurements() -> Test {
    for interface in interfaces()? {
        for deleted in [false, true] {
            for offset in [0, 4, 8, 12, 124] {
                for align in [false, true] {
                    let mut wire = [0xa5; 512];
                    let len = check(report(interface, StationInfo::default()).encode(
                        deleted,
                        false,
                        Encoding::new(&mut wire, offset, align),
                    ))?;
                    assert!(
                        station_attrs(&wire[..len], interface, offset, align, deleted)?.is_empty()
                    );
                }
            }
        }
    }
    Ok(())
}

#[test]
fn independently_qualified_scalar_measurements_preserve_zero_and_width() -> Test {
    let [interface, _] = interfaces()?;
    // Each field alone, and each field with zero, independently exercises validity.
    for value in [0u32, 0x89ab_cdef] {
        let long_value = if value == 0 { 0 } else { 0x0123_4567_89ab_cdef };
        let signal = if value == 0 { 0i8 } else { -73 };
        let mut flags = Vec::from(value.to_ne_bytes());
        flags.extend_from_slice(&(value & 0x55aa_55aa).to_ne_bytes());
        let cases = [
            (
                1,
                StationInfo {
                    inactive_ms: Some(value),
                    ..StationInfo::default()
                },
                value.to_ne_bytes().to_vec(),
            ),
            (
                16,
                StationInfo {
                    connected_seconds: Some(value),
                    ..StationInfo::default()
                },
                value.to_ne_bytes().to_vec(),
            ),
            (
                42,
                StationInfo {
                    assoc_at: Some(long_value),
                    ..StationInfo::default()
                },
                long_value.to_ne_bytes().to_vec(),
            ),
            (
                7,
                StationInfo {
                    signal_dbm: Some(signal),
                    ..StationInfo::default()
                },
                signal.to_ne_bytes().to_vec(),
            ),
            (
                13,
                StationInfo {
                    signal_avg_dbm: Some(signal),
                    ..StationInfo::default()
                },
                signal.to_ne_bytes().to_vec(),
            ),
            (
                27,
                StationInfo {
                    expected_throughput: Some(value),
                    ..StationInfo::default()
                },
                value.to_ne_bytes().to_vec(),
            ),
            (
                17,
                StationInfo {
                    flags: Some((value, value & 0x55aa_55aa)),
                    ..StationInfo::default()
                },
                flags,
            ),
        ];
        verify_scalar_cases(interface, cases)?;
    }
    Ok(())
}

#[test]
fn packet_and_airtime_counters_preserve_zero_and_width() -> Test {
    let [interface, _] = interfaces()?;
    for value in [0u32, 0x89ab_cdef] {
        let long_value = if value == 0 { 0 } else { 0x0123_4567_89ab_cdef };
        let cases = [
            (
                9,
                StationInfo {
                    counters: Counters {
                        rx_packets: Some(value),
                        ..Counters::default()
                    },
                    ..StationInfo::default()
                },
                value.to_ne_bytes().to_vec(),
            ),
            (
                10,
                StationInfo {
                    counters: Counters {
                        tx_packets: Some(value),
                        ..Counters::default()
                    },
                    ..StationInfo::default()
                },
                value.to_ne_bytes().to_vec(),
            ),
            (
                11,
                StationInfo {
                    counters: Counters {
                        tx_retries: Some(value),
                        ..Counters::default()
                    },
                    ..StationInfo::default()
                },
                value.to_ne_bytes().to_vec(),
            ),
            (
                12,
                StationInfo {
                    counters: Counters {
                        tx_failed: Some(value),
                        ..Counters::default()
                    },
                    ..StationInfo::default()
                },
                value.to_ne_bytes().to_vec(),
            ),
            (
                28,
                StationInfo {
                    counters: Counters {
                        rx_dropped: Some(long_value),
                        ..Counters::default()
                    },
                    ..StationInfo::default()
                },
                long_value.to_ne_bytes().to_vec(),
            ),
            (
                32,
                StationInfo {
                    counters: Counters {
                        rx_duration: Some(long_value),
                        ..Counters::default()
                    },
                    ..StationInfo::default()
                },
                long_value.to_ne_bytes().to_vec(),
            ),
            (
                39,
                StationInfo {
                    counters: Counters {
                        tx_duration: Some(long_value),
                        ..Counters::default()
                    },
                    ..StationInfo::default()
                },
                long_value.to_ne_bytes().to_vec(),
            ),
        ];
        verify_scalar_cases(interface, cases)?;
    }
    Ok(())
}

fn verify_scalar_cases(
    interface: InterfaceView,
    cases: impl IntoIterator<Item = (u16, StationInfo<'static>, Vec<u8>)>,
) -> Test {
    for (kind, info, expected) in cases {
        for offset in [0, 4] {
            for align in [false, true] {
                let mut wire = [0xa5; 512];
                let len = check(report(interface, info).encode(
                    false,
                    false,
                    Encoding::new(&mut wire, offset, align),
                ))?;
                let attrs = station_attrs(&wire[..len], interface, offset, align, false)?;
                exact(&attrs, kind, &expected)?;
                assert_eq!(attrs.iter().filter(|a| a.kind() != 33).count(), 1);
            }
        }
    }
    Ok(())
}

#[test]
fn byte_counters_independent_validity_and_truncation() -> Test {
    let [interface, _] = interfaces()?;
    let cases = [
        (None, None, None),
        (Some(ByteCount::Narrow(0)), Some(0u32), None),
        (Some(ByteCount::Narrow(u32::MAX)), Some(u32::MAX), None),
        (Some(ByteCount::Wide(0)), Some(0), Some(0u64)),
        (
            Some(ByteCount::Wide(0xfedc_ba98_7654_3210)),
            Some(0x7654_3210),
            Some(0xfedc_ba98_7654_3210),
        ),
    ];
    for (rx, rx_low, rx_high) in cases {
        for (tx, tx_low, tx_high) in cases {
            let info = StationInfo {
                counters: Counters {
                    rx_bytes: rx,
                    tx_bytes: tx,
                    ..Counters::default()
                },
                ..StationInfo::default()
            };
            for offset in [0, 4] {
                for align in [false, true] {
                    let mut wire = [0xa5; 512];
                    let len = check(report(interface, info).encode(
                        false,
                        false,
                        Encoding::new(&mut wire, offset, align),
                    ))?;
                    let attrs = station_attrs(&wire[..len], interface, offset, align, false)?;
                    for (kind, value) in [(2, rx_low), (3, tx_low)] {
                        if let Some(value) = value {
                            exact(&attrs, kind, &value.to_ne_bytes())?;
                        } else {
                            absent(&attrs, kind);
                        }
                    }
                    for (kind, value) in [(23, rx_high), (24, tx_high)] {
                        if let Some(value) = value {
                            exact(&attrs, kind, &value.to_ne_bytes())?;
                        } else {
                            absent(&attrs, kind);
                        }
                    }
                    assert!(attrs.iter().all(|a| [2, 3, 23, 24, 33].contains(&a.kind())));
                }
            }
        }
    }
    Ok(())
}

const fn cap(kind: u16, bytes: &'static [u8]) -> Capability<'static> {
    Capability { kind, bytes }
}

#[test]
fn partial_he_rx_fields_preserve_absent_bitrate_nss_dcm_and_ru() -> Test {
    use wireless_cfg80211::dispatch::replies::with_he_mcs_gi;
    use wireless_ieee80211::phy::Guard;

    let [interface, _] = interfaces()?;
    for (guard, code) in [(Guard::Ns800, 0), (Guard::Ns1600, 1), (Guard::Ns3200, 2)] {
        with_he_mcs_gi(7, guard, |rx_rate| -> Test {
            let mut wire = [0; 512];
            let info = StationInfo {
                rx_rate,
                ..StationInfo::default()
            };
            let len = check(report(interface, info).encode(
                false,
                false,
                Encoding::new(&mut wire, 0, true),
            ))?;
            let attrs = station_attrs(&wire[..len], interface, 0, true, false)?;
            let rate = children(one(&attrs, 14)?)?;
            assert_eq!(rate.len(), 2);
            exact(&rate, 13, &[7])?;
            exact(&rate, 15, &[code])
        })?;
    }
    with_he_mcs_gi(12, Guard::Ns800, |rate| assert!(rate.is_none()));
    Ok(())
}

#[test]
fn rates_preserve_phy_fields_and_bitrate_boundaries() -> Test {
    let [interface, _] = interfaces()?;
    let phy: &[&[Capability<'_>]] = &[
        &[],
        &[cap(2, &[7]), cap(3, &[]), cap(4, &[])],
        &[cap(6, &[9]), cap(7, &[2]), cap(8, &[])],
        &[
            cap(13, &[7]),
            cap(14, &[2]),
            cap(15, &[1]),
            cap(16, &[0]),
            cap(17, &[3]),
        ],
        &[cap(18, &[]), cap(19, &[13]), cap(20, &[2]), cap(21, &[2])],
        &[cap(19, &[9]), cap(20, &[2]), cap(21, &[0]), cap(22, &[5])],
    ];
    for fields in phy {
        for bitrate in [
            None,
            Some(0),
            Some(1),
            Some(65_535),
            Some(65_536),
            Some(u32::MAX),
        ] {
            let rate = LinkRate { bitrate, fields };
            for is_tx in [false, true] {
                let info = if is_tx {
                    StationInfo {
                        tx_rate: Some(rate),
                        ..StationInfo::default()
                    }
                } else {
                    StationInfo {
                        rx_rate: Some(rate),
                        ..StationInfo::default()
                    }
                };
                let mut wire = [0xa5; 512];
                let len = check(report(interface, info).encode(
                    false,
                    false,
                    Encoding::new(&mut wire, 0, true),
                ))?;
                let attrs = station_attrs(&wire[..len], interface, 0, true, false)?;
                assert_eq!(attrs.len(), 1);
                let kind = if is_tx { 8 } else { 14 };
                let nested = one(&attrs, kind)?;
                // Legacy rate nesting has no NLA_F_NESTED flag.
                assert_eq!(nested.raw, kind);
                let attrs = children(nested)?;
                let count = match bitrate {
                    None | Some(0) => {
                        absent(&attrs, 1);
                        absent(&attrs, 5);
                        0
                    }
                    Some(value @ 1..=65_535) => {
                        exact(&attrs, 5, &value.to_ne_bytes())?;
                        exact(&attrs, 1, &check(u16::try_from(value))?.to_ne_bytes())?;
                        2
                    }
                    Some(value) => {
                        exact(&attrs, 5, &value.to_ne_bytes())?;
                        absent(&attrs, 1);
                        1
                    }
                };
                for field in *fields {
                    exact(&attrs, field.kind, field.bytes)?;
                }
                assert_eq!(attrs.len(), fields.len() + count);
            }
        }
    }
    Ok(())
}

#[test]
fn short_and_invalid_output_never_publish_header_and_can_retry() -> Test {
    let [interface, _] = interfaces()?;
    let fields = [cap(19, &[13]), cap(20, &[2]), cap(21, &[1])];
    let info = StationInfo {
        inactive_ms: Some(0),
        connected_seconds: Some(42),
        assoc_at: Some(u64::MAX),
        signal_dbm: Some(-128),
        signal_avg_dbm: Some(-1),
        expected_throughput: Some(0),
        flags: Some((0x5a, 0x12)),
        counters: Counters {
            rx_bytes: Some(ByteCount::Wide(u64::MAX)),
            tx_bytes: Some(ByteCount::Wide(0)),
            rx_packets: Some(1),
            tx_packets: Some(2),
            tx_retries: Some(3),
            tx_failed: Some(4),
            rx_dropped: Some(5),
            rx_duration: Some(6),
            tx_duration: Some(7),
        },
        tx_rate: Some(LinkRate {
            bitrate: Some(65_536),
            fields: &fields,
        }),
        rx_rate: Some(LinkRate {
            bitrate: Some(65_535),
            fields: &fields,
        }),
    };
    let station = report(interface, info);
    for offset in [0, 4] {
        for align in [false, true] {
            let mut reference = [0xa5; 512];
            let n =
                check(station.encode(false, false, Encoding::new(&mut reference, offset, align)))?;
            for capacity in 0..n {
                let mut scratch = [0xa5; 512];
                assert_eq!(
                    station.encode(
                        false,
                        false,
                        Encoding::new(&mut scratch[..capacity], offset, align)
                    ),
                    Err(Error::MESSAGE_SIZE)
                );
                assert_eq!(&scratch[..4], &[0xa5; 4]);
                assert!(scratch[capacity..].iter().all(|&b| b == 0xa5));
                assert_eq!(
                    check(station.encode(
                        false,
                        false,
                        Encoding::new(&mut scratch[..n], offset, align)
                    ))?,
                    n
                );
                assert_eq!(&scratch[..n], &reference[..n]);
            }
        }
    }
    let mut scratch = [0xa5; 512];
    assert_eq!(
        station.encode(false, false, Encoding::new(&mut scratch, 1, true)),
        Err(Error::INVALID)
    );
    assert_eq!(
        station.encode(
            false,
            false,
            Encoding::new(&mut scratch, usize::MAX - 3, true)
        ),
        Err(Error::MESSAGE_SIZE)
    );
    let invalid = InterfaceView {
        spec: wireless_cfg80211::inventory::InterfaceSpec {
            ifindex: None,
            ..interface.spec
        },
        ..interface
    };
    assert_eq!(
        report(invalid, info).encode(false, false, Encoding::new(&mut scratch, 0, true)),
        Err(Error::INVALID)
    );
    assert_eq!(scratch, [0xa5; 512]);
    Ok(())
}

#[test]
fn mixed_report_retains_distinct_transmit_receive_and_peer_measurements() -> Test {
    let [interface, nan] = interfaces()?;
    // Deliberately use distinct TX/RX values and different PHYs: a shared
    // mutable scratch value or swapped direction must not pass.
    let tx_fields = [cap(19, &[13]), cap(20, &[2]), cap(21, &[1])];
    let rx_fields = [cap(13, &[5]), cap(14, &[1]), cap(15, &[2]), cap(16, &[0])];
    let info = StationInfo {
        inactive_ms: Some(0),
        connected_seconds: Some(90),
        assoc_at: Some(0x0123_4567_89ab_cdef),
        signal_dbm: Some(-80),
        signal_avg_dbm: Some(-64),
        expected_throughput: None,
        flags: Some((0x36, 0x14)),
        counters: Counters {
            rx_bytes: Some(ByteCount::Wide(0x0123_4567_89ab_cdef)),
            tx_bytes: Some(ByteCount::Narrow(0x7654_3210)),
            rx_packets: Some(12),
            tx_packets: Some(31),
            tx_retries: Some(0),
            tx_failed: None,
            rx_dropped: Some(7),
            rx_duration: None,
            tx_duration: Some(0x1_0000_0000),
        },
        tx_rate: Some(LinkRate {
            bitrate: Some(120_000),
            fields: &tx_fields,
        }),
        rx_rate: Some(LinkRate {
            bitrate: Some(4_000),
            fields: &rx_fields,
        }),
    };
    for interface in [interface, nan] {
        for deleted in [false, true] {
            for offset in [0, 4] {
                let mut wire = [0xa5; 512];
                let n = check(report(interface, info).encode(
                    deleted,
                    false,
                    Encoding::new(&mut wire, offset, true),
                ))?;
                let attrs = station_attrs(&wire[..n], interface, offset, true, deleted)?;
                verify_mixed_scalars(&attrs)?;
                let tx = children(one(&attrs, 8)?)?;
                exact(&tx, 5, &120_000u32.to_ne_bytes())?;
                absent(&tx, 1);
                exact(&tx, 19, &[13])?;
                exact(&tx, 20, &[2])?;
                exact(&tx, 21, &[1])?;
                assert_eq!(tx.len(), 4);
                let rx = children(one(&attrs, 14)?)?;
                exact(&rx, 5, &4_000u32.to_ne_bytes())?;
                exact(&rx, 1, &4_000u16.to_ne_bytes())?;
                exact(&rx, 13, &[5])?;
                exact(&rx, 14, &[1])?;
                exact(&rx, 15, &[2])?;
                exact(&rx, 16, &[0])?;
                assert_eq!(rx.len(), 6);
                assert_eq!(attrs.iter().filter(|a| a.kind() != 33).count(), 16);
            }
        }
    }
    Ok(())
}

fn verify_mixed_scalars(attrs: &[Attr<'_>]) -> Test {
    for (kind, value) in [
        (1, 0u32),
        (16, 90),
        (2, 0x89ab_cdef),
        (3, 0x7654_3210),
        (9, 12),
        (10, 31),
        (11, 0),
    ] {
        exact(attrs, kind, &value.to_ne_bytes())?;
    }
    for (kind, value) in [
        (42, 0x0123_4567_89ab_cdefu64),
        (23, 0x0123_4567_89ab_cdef),
        (28, 7),
        (39, 0x1_0000_0000),
    ] {
        exact(attrs, kind, &value.to_ne_bytes())?;
    }
    exact(attrs, 7, &(-80i8).to_ne_bytes())?;
    exact(attrs, 13, &(-64i8).to_ne_bytes())?;
    let mut flags = [0u8; 8];
    flags[..4].copy_from_slice(&0x36u32.to_ne_bytes());
    flags[4..].copy_from_slice(&0x14u32.to_ne_bytes());
    exact(attrs, 17, &flags)?;
    for kind in [12, 24, 27, 32] {
        absent(attrs, kind);
    }
    Ok(())
}

const fn observed_he_rate() -> wireless_mac80211::rate_quality::Rate {
    use core::num::NonZeroU32;
    use wireless_mac80211::rate_quality::{Format, Index, Mode, Phy, Rate};
    Rate {
        format: Some(Format::HeSu),
        phy: Phy::He,
        index: Index::Mcs(5),
        nss: NonZeroU32::new(2),
        gi_ns: None,
        width_mhz: NonZeroU32::new(80),
        allocation: None,
        mode: Some(Mode::Su),
        ldpc: None,
        stbc: None,
        dcm: Some(false),
        beamformed: None,
    }
}

type RateCase = (
    wireless_mac80211::rate_quality::Rate,
    &'static [(u16, &'static [u8])],
);

fn check_observed_cases(cases: &[RateCase]) -> Test {
    use wireless_cfg80211::dispatch::replies::with_observed_rate;
    let [interface, _] = interfaces()?;
    for &(rate, expected) in cases {
        with_observed_rate(Some(rate), |tx_rate| -> Test {
            let info = StationInfo {
                tx_rate,
                ..StationInfo::default()
            };
            let mut wire = [0; 512];
            let len = check(report(interface, info).encode(
                false,
                false,
                Encoding::new(&mut wire, 0, true),
            ))?;
            let attrs = station_attrs(&wire[..len], interface, 0, true, false)?;
            if expected.is_empty() {
                assert!(attrs.is_empty());
            } else {
                let fields = children(one(&attrs, 8)?)?;
                assert_eq!(fields.len(), expected.len());
                for (kind, bytes) in expected {
                    exact(&fields, *kind, bytes)?;
                }
                absent(&fields, 1);
                absent(&fields, 5);
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn observed_phy_fields_preserve_missing_guard_interval_and_allocation() -> Test {
    use wireless_ieee80211::phy::Ru;
    use wireless_mac80211::rate_quality::{Allocation, Format, Index, Phy, Rate};
    let he = observed_he_rate();
    let cases: [RateCase; 7] = [
        (he, &[(8, &[]), (13, &[5]), (14, &[2]), (16, &[0])]),
        (
            Rate {
                gi_ns: NonZeroU32::new(1600),
                ..he
            },
            &[(8, &[]), (13, &[5]), (14, &[2]), (15, &[1]), (16, &[0])],
        ),
        (
            Rate {
                phy: Phy::Eht,
                format: Some(Format::EhtMu),
                index: Index::Mcs(13),
                width_mhz: NonZeroU32::new(320),
                dcm: None,
                ..he
            },
            &[(18, &[]), (19, &[13]), (20, &[2])],
        ),
        (
            Rate {
                format: Some(Format::HeMu),
                mode: None,
                allocation: Some(Allocation::Ru(Ru::R106)),
                ..he
            },
            &[(13, &[5]), (14, &[2]), (16, &[0]), (17, &[2])],
        ),
        (
            Rate {
                phy: Phy::Eht,
                format: Some(Format::EhtMu),
                mode: None,
                allocation: Some(Allocation::Ru(Ru::R996Plus484)),
                width_mhz: NonZeroU32::new(160),
                ..he
            },
            &[(19, &[5]), (20, &[2]), (22, &[9])],
        ),
        (
            Rate {
                format: Some(Format::HeMu),
                mode: None,
                ..he
            },
            &[],
        ),
        (
            Rate {
                format: Some(Format::HeExtended),
                ..he
            },
            &[],
        ),
    ];
    check_observed_cases(&cases)
}

#[test]
fn observed_ht_vht_and_invalid_fields() -> Test {
    use wireless_ieee80211::phy::Bandwidth;
    use wireless_mac80211::rate_quality::{Allocation, Format, Phy, Rate};
    let he = observed_he_rate();
    let cases: [RateCase; 5] = [
        (
            Rate {
                phy: Phy::Ht,
                format: Some(Format::HtMixed),
                width_mhz: NonZeroU32::new(40),
                ..he
            },
            &[],
        ),
        (
            Rate {
                phy: Phy::Ht,
                format: Some(Format::HtMixed),
                width_mhz: NonZeroU32::new(40),
                gi_ns: NonZeroU32::new(400),
                ..he
            },
            &[(2, &[13]), (3, &[]), (4, &[])],
        ),
        (
            Rate {
                phy: Phy::Vht,
                format: Some(Format::Vht),
                gi_ns: NonZeroU32::new(800),
                width_mhz: NonZeroU32::new(160),
                allocation: Some(Allocation::Full(Bandwidth::M80Plus80)),
                ..he
            },
            &[(6, &[5]), (7, &[2]), (9, &[])],
        ),
        (
            Rate {
                nss: NonZeroU32::new(9),
                ..he
            },
            &[],
        ),
        (
            Rate {
                gi_ns: NonZeroU32::new(400),
                ..he
            },
            &[],
        ),
    ];
    check_observed_cases(&cases)
}

#[test]
fn complete_he_receive_rates_report_both_bitrate_attributes() -> Test {
    use wireless_cfg80211::dispatch::replies::with_observed_rate;
    use wireless_ieee80211::phy::{Allocation, Bandwidth};
    use wireless_mac80211::rate_quality::{Index, Rate};

    let [interface, _] = interfaces()?;
    let full = Rate {
        width_mhz: NonZeroU32::new(20),
        allocation: Some(Allocation::Full(Bandwidth::M20)),
        gi_ns: NonZeroU32::new(800),
        index: Index::Mcs(11),
        ..observed_he_rate()
    };
    for (rate, expected) in [
        (full, Some(2867_u16)),
        (
            Rate {
                nss: Some(NonZeroU32::MIN),
                index: Index::Mcs(8),
                ..full
            },
            Some(1032),
        ),
        (
            Rate {
                gi_ns: None,
                ..full
            },
            None,
        ),
        (Rate { dcm: None, ..full }, None),
        (
            Rate {
                allocation: None,
                ..full
            },
            None,
        ),
    ] {
        with_observed_rate(Some(rate), |rx_rate| -> Test {
            let mut wire = [0; 512];
            let info = StationInfo {
                rx_rate,
                ..StationInfo::default()
            };
            let len = check(report(interface, info).encode(
                false,
                false,
                Encoding::new(&mut wire, 0, true),
            ))?;
            let attrs = station_attrs(&wire[..len], interface, 0, true, false)?;
            let fields = children(one(&attrs, 14)?)?;
            if let Some(value) = expected {
                exact(&fields, 1, &value.to_ne_bytes())?;
                exact(&fields, 5, &u32::from(value).to_ne_bytes())?;
            } else {
                absent(&fields, 1);
                absent(&fields, 5);
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[test]
fn observed_legacy_rate_reports_exact_bitrate() -> Test {
    use wireless_cfg80211::dispatch::replies::with_observed_rate;
    use wireless_mac80211::rate_quality::{Index, Phy, Rate};
    let [interface, _] = interfaces()?;
    let he = observed_he_rate();
    let legacy = Rate {
        phy: Phy::Ofdm,
        format: None,
        index: Index::Legacy(NonZeroU32::MIN.saturating_add(539)),
        nss: NonZeroU32::new(1),
        width_mhz: NonZeroU32::new(20),
        dcm: None,
        ..he
    };
    with_observed_rate(Some(legacy), |tx_rate| -> Test {
        let mut wire = [0; 512];
        let len = check(
            report(
                interface,
                StationInfo {
                    tx_rate,
                    ..StationInfo::default()
                },
            )
            .encode(false, false, Encoding::new(&mut wire, 0, true)),
        )?;
        let attrs = station_attrs(&wire[..len], interface, 0, true, false)?;
        let fields = children(one(&attrs, 8)?)?;
        exact(&fields, 1, &540_u16.to_ne_bytes())?;
        exact(&fields, 5, &540_u32.to_ne_bytes())?;
        assert_eq!(fields.len(), 2);
        Ok(())
    })
}

struct SparseMld;

impl wireless_cfg80211::dispatch::replies::StationLinks for SparseMld {
    fn link(&self, id: u8) -> Option<wireless_cfg80211::dispatch::replies::StationLink> {
        use wireless_cfg80211::dispatch::replies::{LinkStationInfo, StationLink};
        use wireless_mac80211::{
            mlme::topology::Address,
            rate_quality::{Index, Rate},
        };
        let (last, rate, count) = match id {
            2 => (0x42, Some(observed_he_rate()), 0),
            14 => (
                0x4e,
                Some(Rate {
                    index: Index::Mcs(3),
                    ..observed_he_rate()
                }),
                u64::MAX,
            ),
            _ => return None,
        };
        Some(StationLink {
            address: Address::new([2, 0, 0, 0, 0, last])?,
            info: LinkStationInfo {
                tx_rate: rate,
                counters: Counters {
                    tx_bytes: Some(ByteCount::Wide(count)),
                    ..Counters::default()
                },
                ..LinkStationInfo::default()
            },
        })
    }
}

#[test]
fn mld_station_dump_keeps_sparse_link_identity_and_independent_measurements() -> Test {
    use wireless_cfg80211::{dispatch::replies::StationMlo, nl80211::uapi as u};
    let [interface, _] = interfaces()?;
    let station = Station {
        interface: InterfaceView {
            valid_links: (1 << 2) | (1 << 14),
            ..interface
        },
        mlo: Some(StationMlo {
            // The original association link may already have been removed.
            association_link: 1,
            valid_links: (1 << 2) | (1 << 14),
            links: &SparseMld,
        }),
        ..report(interface, StationInfo::default())
    };
    for start in [0, 4] {
        let mut wire = [0; 1024];
        let len = check(station.encode(false, true, Encoding::new(&mut wire, start, true)))?;
        let attrs = parse(&wire[4..len], start + 20)?;
        exact(&attrs, u::NL80211_ATTR_MAC, &PEER)?;
        exact(&attrs, u::NL80211_ATTR_MLD_ADDR, &PEER)?;
        exact(&attrs, u::NL80211_ATTR_MLO_LINK_ID, &[1])?;
        assert!(children(one(&attrs, u::NL80211_ATTR_STA_INFO)?)?.is_empty());
        let list = one(&attrs, u::NL80211_ATTR_MLO_LINKS)?;
        assert_eq!(list.raw, u::NL80211_ATTR_MLO_LINKS | 0x8000);
        let entries = children(list)?;
        assert_eq!(entries.len(), 2);
        for (number, mac, mcs, count) in [(2_u8, 0x42, 5, 0_u64), (14, 0x4e, 3, u64::MAX)] {
            let entry = one(&entries, u16::from(number) + 1)?;
            assert_eq!(entry.raw, (u16::from(number) + 1) | 0x8000);
            let fields = children(entry)?;
            exact(&fields, u::NL80211_ATTR_MLO_LINK_ID, &[number])?;
            exact(&fields, u::NL80211_ATTR_MAC, &[2, 0, 0, 0, 0, mac])?;
            let info = one(&fields, u::NL80211_ATTR_STA_INFO)?;
            assert_eq!(info.raw, u::NL80211_ATTR_STA_INFO);
            let info = children(info)?;
            exact(&info, u::NL80211_STA_INFO_TX_BYTES64, &count.to_ne_bytes())?;
            verify_padding(
                &info,
                u::NL80211_STA_INFO_PAD,
                &[u::NL80211_STA_INFO_TX_BYTES64],
                true,
            )?;
            let rate = children(one(&info, u::NL80211_STA_INFO_TX_BITRATE)?)?;
            exact(&rate, u::NL80211_RATE_INFO_HE_MCS, &[mcs])?;
            absent(&rate, u::NL80211_RATE_INFO_HE_GI);
            absent(&rate, u::NL80211_RATE_INFO_BITRATE32);
            absent(&info, u::NL80211_STA_INFO_TX_RETRIES);
            absent(&info, u::NL80211_STA_INFO_RX_BITRATE);
        }
        let mut scalar = [0; 1024];
        let n = check(station.encode(false, false, Encoding::new(&mut scalar, start, true)))?;
        let attrs = parse(&scalar[4..n], start + 20)?;
        exact(&attrs, u::NL80211_ATTR_MLD_ADDR, &PEER)?;
        absent(&attrs, u::NL80211_ATTR_MLO_LINKS);
        for size in 0..len {
            let mut short = [0xa5; 1024];
            assert_eq!(
                station.encode(false, true, Encoding::new(&mut short[..size], start, true)),
                Err(Error::MESSAGE_SIZE)
            );
            assert_eq!(&short[..4], &[0xa5; 4]);
        }
    }
    Ok(())
}

#[test]
fn mld_station_rejects_foreign_or_missing_link_source() -> Test {
    use wireless_cfg80211::dispatch::replies::StationMlo;
    let [interface, _] = interfaces()?;
    let mut station = report(
        InterfaceView {
            valid_links: (1 << 2) | (1 << 3),
            ..interface
        },
        StationInfo::default(),
    );
    for (association_link, valid_links, expected) in [
        (15, 1 << 2, Error::INVALID),
        (2, 1 << 14, Error::INVALID),
        (2, 1 << 3, Error::PROTOCOL),
    ] {
        station.mlo = Some(StationMlo {
            association_link,
            valid_links,
            links: &SparseMld,
        });
        let mut wire = [0xa5; 1024];
        assert_eq!(
            station.encode(false, true, Encoding::new(&mut wire, 0, true)),
            Err(expected)
        );
        assert_eq!(&wire[..4], &[0xa5; 4]);
    }
    Ok(())
}
