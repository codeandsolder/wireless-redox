// SPDX-License-Identifier: GPL-2.0-only
//! Independent Connac3 firmware ABI and RF ceiling invariants.
use wireless_ieee80211::channel::Band;
use wireless_mt7925::{
    clc::Country,
    power::{self, Density, Error, Rates, Record},
};

#[test]
fn sku_modulations_have_distinct_wire_slots() {
    // Connac3 SKU fields, not a second invocation of the native encoder.
    let mut rates = Rates::uniform(0);
    rates.cck = [-8, -7, -6, -5];
    rates.ofdm = [1, 2, 3, 4, 5, 6, 7, 8];
    rates.mcs = [[-20; 10], [-21; 10], [-22; 10], [-23; 10]];
    rates.he = [
        [10; 12], [11; 12], [12; 12], [13; 12], [14; 12], [15; 12], [16; 12],
    ];
    rates.eht = core::array::from_fn(|row| [-40 + i8::try_from(row).unwrap_or_default(); 16]);
    // Each EHT row contains sixteen rates.
    let mut expected = [127; 449];
    expected[..4].copy_from_slice(&[-8, -7, -6, -5]);
    expected[4..12].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    expected[44..52].fill(-20);
    expected[52..60].fill(-21);
    expected[60] = -20;
    expected[61..71].fill(-20);
    expected[73..83].fill(-21);
    expected[85..95].fill(-22);
    expected[97..107].fill(-23);
    for (row, value) in expected[109..193]
        .as_chunks_mut::<12>()
        .0
        .iter_mut()
        .zip(10..17)
    {
        row.fill(value);
    }
    for (row, value) in expected[193..449]
        .as_chunks_mut::<16>()
        .0
        .iter_mut()
        .zip(-40..-24)
    {
        row.fill(value);
    }
    assert_eq!(rates.encode(Band::Ghz2), expected);
    expected[..4].fill(127);
    assert_eq!(rates.encode(Band::Ghz5), expected);
    assert_eq!(rates.encode(Band::Ghz6), expected);
}

#[test]
fn rate_and_density_ceilings_never_raise_a_previous_limit() -> Result<(), &'static str> {
    let mut rates = Rates::uniform(31);
    rates.cck = [-40; 4];
    rates.ofdm[0] = i8::MIN;
    rates.mcs[3][9] = -19;
    let mut table = [40; 449];
    table[5] = -60;
    rates.restrict(Band::Ghz5, &mut table);
    assert_eq!(table[..4], [40; 4]);
    assert_eq!(table[4], -127);
    assert_eq!(table[5], -60);
    assert_eq!(table[6..12], [31; 6]);
    assert_eq!(table[12..44], [40; 32]);
    assert_eq!(table[106], -19);
    assert_eq!(table[107..109], [40; 2]);

    let mut spread = Rates::uniform(0);
    spread.he[0][0] = 20;
    spread.eht[15][15] = 50;
    let density = Density::new(-30, Some(&spread)).ok_or("valid density")?;
    let before = table;
    density.restrict(Band::Ghz5, &mut table);
    assert!(table.iter().zip(before).all(|(&new, old)| new <= old));
    assert_eq!(table[..4], [-30; 4]);
    assert_eq!(table[4], -127);
    assert_eq!(table[5], -60);
    assert_eq!(table[12..44], [-30; 32]);
    assert_eq!(table[109], -10);
    assert_eq!(table[110], -30);
    assert_eq!(table[448], 20);
    assert!(Density::new(-128, None).is_none());
    spread.eht[15][15] = 51;
    assert!(Density::new(-30, Some(&spread)).is_none());
    spread.eht[15][15] = -1;
    assert!(Density::new(-30, Some(&spread)).is_none());
    Ok(())
}

#[test]
fn power_batch_has_exact_extent_and_final_channel_marker() -> Result<(), String> {
    let country = Country::new(*b"PL").map_err(|error| format!("{error:?}"))?;
    let records = [
        Record {
            channel: 13,
            limits: [-127; 449],
        },
        Record {
            channel: 14,
            limits: [42; 449],
        },
    ];
    let mut output = [0xa5; 1402];
    let len = power::batch(country, Band::Ghz2, 12, &records, &mut output)
        .map_err(|error| format!("{error:?}"))?;
    assert_eq!(len, 952);
    assert_eq!(
        output[..20],
        [
            0, 0, 0, 0, 1, 0, 0xb4, 3, 0, 0, 0, 0, 2, 1, 1, 0, b'P', b'L', 0, 0
        ]
    );
    assert_eq!(output[20..52], [0; 32]);
    assert_eq!(output[52], 13);
    assert_eq!(output[53..502], [129; 449]);
    assert_eq!(output[502], 14);
    assert_eq!(output[503..952], [42; 449]);
    assert_eq!(output[952..], [0xa5; 450]);
    let first = [
        Record {
            channel: 36,
            limits: [1; 449],
        },
        Record {
            channel: 38,
            limits: [2; 449],
        },
        Record {
            channel: 40,
            limits: [3; 449],
        },
    ];
    assert_eq!(
        power::batch(country, Band::Ghz5, 0, &first, &mut output),
        Ok(1402)
    );
    assert_eq!(
        output[..20],
        [
            0, 0, 0, 0, 1, 0, 0x76, 5, 0, 0, 0, 0, 3, 2, 0, 0, b'P', b'L', 0, 0
        ]
    );
    assert_eq!([output[52], output[502], output[952]], [36, 38, 40]);
    assert_eq!(output[53..502], [1; 449]);
    assert_eq!(output[503..952], [2; 449]);
    assert_eq!(output[953..], [3; 449]);
    Ok(())
}

#[test]
fn malformed_power_batches_leave_destination_untouched() {
    let record = Record {
        channel: 1,
        limits: [0; 449],
    };
    let records = [
        record.clone(),
        Record {
            channel: 2,
            ..record
        },
    ];
    let mut output = [0xa5; 1402];
    for (band, offset, rows) in [
        (Band::Ghz2, 0, &[][..]),
        (Band::Ghz60, 0, &records[..1]),
        (Band::Ghz2, 1, &records[..]),
        (Band::Ghz2, usize::MAX, &records[..]),
        (Band::Ghz6, 0, &records[..]),
    ] {
        assert_eq!(
            power::batch(Country::WORLD, band, offset, rows, &mut output),
            Err(Error::Geometry)
        );
        assert_eq!(output, [0xa5; 1402]);
    }
    assert_eq!(
        power::batch(Country::WORLD, Band::Ghz2, 0, &records, &mut output[..951]),
        Err(Error::Output)
    );
    assert_eq!(output, [0xa5; 1402]);
}

#[test]
fn interface_selectors_and_roles_preserve_firmware_identity()
-> Result<(), wireless_mt7925::control::Error> {
    use core::num::NonZeroU64;
    use wireless_mt7925::{
        control::{self, Connection, Selectors},
        session::Epoch,
        station::{Operation, Registry},
    };

    let mut registry = Registry::new(Epoch {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    });
    let _first = registry.reserve_interface()?;
    let station = registry.reserve_interface()?;
    let broadcast = registry.reserve_broadcast(station)?;
    let ticket = registry.begin_interface(station, Operation::Install, Some(broadcast))?;
    let target = registry.target(ticket)?;
    let mac = [2, 1, 2, 3, 4, 5];
    let selectors = Selectors {
        own_mac: 17,
        radio: None,
        wmm: 2,
        firmware_link: 3,
    };
    let mut device = [0xa5; 40];
    let request = control::device(target, selectors, mac, true, &mut device)?;
    assert_eq!(
        request.bytes(),
        &[17, 255, 0, 0, 0, 0, 12, 0, 1, 3, 2, 1, 2, 3, 4, 5]
    );
    assert_eq!(device[16..], [0xa5; 24]);

    let mut basic = [0xa5; 40];
    for (role, code, state) in [
        (Connection::InfrastructureStation, [1, 0, 1, 0], 1),
        (Connection::InfrastructureAp, [2, 0, 1, 0], 1),
        (Connection::P2pGo, [2, 0, 2, 0], 1),
        (Connection::AdHoc, [4, 0, 4, 0], 1),
        (Connection::Nan, [0, 0, 64, 0], 0),
    ] {
        let request =
            control::interface_basic(&registry, target, selectors, role, broadcast, &mut basic)?;
        let mut expected = [0; 36];
        expected[..12].copy_from_slice(&[1, 0, 0, 0, 0, 0, 32, 0, 1, 17, 0, 255]);
        expected[12..16].copy_from_slice(&code);
        expected[16..18].copy_from_slice(&[state, 2]);
        expected[24..26].copy_from_slice(&broadcast.wlan.to_le_bytes());
        expected[30..32].copy_from_slice(&station.wlan.to_le_bytes());
        expected[35] = 3;
        assert_eq!(request.bytes(), &expected);
        assert_eq!(basic[36..], [0xa5; 4]);
    }
    let boundary = Selectors {
        own_mac: 16,
        radio: Some(2),
        ..selectors
    };
    let request = control::interface_basic(
        &registry,
        target,
        boundary,
        Connection::P2pGo,
        broadcast,
        &mut basic,
    )?;
    assert_eq!(&request.bytes()[8..12], &[1, 16, 16, 2]);

    invalid_interface_requests(&registry, target, selectors, broadcast, mac);
    Ok(())
}

fn invalid_interface_requests(
    registry: &wireless_mt7925::station::Registry,
    target: wireless_mt7925::station::Target,
    selectors: wireless_mt7925::control::Selectors,
    broadcast: wireless_mt7925::status::Station,
    mac: [u8; 6],
) {
    use wireless_mt7925::control::{self, Connection, Selectors};
    let station = target.station();
    assert_ne!(station, broadcast);
    let mut basic = [0xa5; 40];

    assert!(matches!(
        control::interface_basic(
            registry,
            target,
            selectors,
            Connection::P2pGo,
            station,
            &mut basic
        ),
        Err(control::Error::Target)
    ));
    assert_eq!(basic, [0xa5; 40]);
    assert!(matches!(
        control::device(target, selectors, mac, false, &mut basic),
        Err(control::Error::Target)
    ));
    assert_eq!(basic, [0xa5; 40]);
    for invalid in [
        Selectors {
            own_mac: 64,
            ..selectors
        },
        Selectors {
            radio: Some(3),
            ..selectors
        },
        Selectors {
            wmm: 4,
            ..selectors
        },
        Selectors {
            firmware_link: 4,
            ..selectors
        },
    ] {
        assert!(matches!(
            control::device(target, invalid, mac, true, &mut basic),
            Err(control::Error::Geometry)
        ));
        assert_eq!(basic, [0xa5; 40]);
    }
}

#[test]
fn scan_advertisement_requires_real_producer_and_matching_wire_features() {
    use wireless_mt7925::scan::HostLimits;
    // Pinned nl80211 FEATURE_SCAN_FLUSH = 0x80,
    // FEATURE_SCAN_RANDOM_MAC_ADDR = 0x20000000, EXT_SCAN_FREQ_KHZ = 47.
    let all = HostLimits {
        ssids: 10,
        ie_bytes: 600,
        flags: 0x200a,
    };
    let features = 0x2000_0080;
    let extended = 1 << 47;
    assert!(all.qualify(true, true, features, extended).is_ok());
    assert!(all.qualify(false, true, features, extended).is_err());
    assert!(all.qualify(true, false, features, extended).is_err());
    assert!(all.qualify(true, true, features ^ 0x80, extended).is_err());
    assert!(
        all.qualify(true, true, features ^ 0x2000_0000, extended)
            .is_err()
    );
    assert!(all.qualify(true, true, features, 0).is_err());
    assert!(all.qualify(true, true, features | 0x100, extended).is_err());
    assert!(
        all.qualify(true, true, features | 0x4000_0000, extended)
            .is_err()
    );
    assert!(
        all.qualify(true, true, features, extended | (1 << 29))
            .is_err()
    );

    // No false positive for unrelated PHY features; a passive-only
    // service may expose zero SSIDs and no optional flags.
    let absent = HostLimits::default();
    assert!(absent.qualify(false, true, 1, 1).is_ok());
    assert!(absent.qualify(true, false, 1, 1).is_ok());
    assert!(absent.qualify(false, true, 0x80, 0).is_err());
    assert!(absent.qualify(false, true, 0, extended).is_err());
    assert!(
        HostLimits { ssids: 1, ..absent }
            .qualify(false, true, 0, 0)
            .is_err()
    );
    assert!(
        HostLimits {
            ie_bytes: 1,
            ..absent
        }
        .qualify(false, true, 0, 0)
        .is_err()
    );
    assert!(
        HostLimits { ssids: 11, ..all }
            .qualify(true, true, features, extended)
            .is_err()
    );
    assert!(
        HostLimits {
            ie_bytes: 601,
            ..all
        }
        .qualify(true, true, features, extended)
        .is_err()
    );
    for flag in [
        1,
        4,
        16,
        32,
        64,
        128,
        256,
        512,
        1024,
        2048,
        4096,
        16384,
        1 << 31,
    ] {
        assert!(
            HostLimits {
                flags: flag,
                ..absent
            }
            .qualify(true, true, 0, 0)
            .is_err()
        );
    }
    let flush_only = HostLimits { flags: 2, ..all };
    assert!(flush_only.qualify(true, false, 0x80, 0).is_ok());
}
