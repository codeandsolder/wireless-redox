// SPDX-License-Identifier: GPL-2.0-only
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mt7925::{
    capability::Capabilities,
    legacy::{self, Modulation},
    profile::{BandLimit, BandProfile, Error, Limits, Mode, Modes, Profile, Role, Roles, Width},
    regulatory::{self, flags},
};

const MAC: [u8; 6] = [2, 1, 2, 3, 4, 5];
const WIDTHS: [Width; 4] = [Width::Mhz20, Width::Mhz40, Width::Mhz80, Width::Mhz160];

fn caps(width: u8, streams: u8, coding: [u8; 4]) -> Result<Capabilities, String> {
    let mut bytes = vec![3, 0, 0, 0, 7, 0, 10, 0];
    bytes.extend(MAC);
    bytes.extend([8, 0, 17, 0, 1, 1, 1, width, streams, 1]);
    bytes.extend(coding);
    bytes.extend([3, 1, 1, 24, 0, 5, 0, 1]);
    Capabilities::parse(&bytes).map_err(|error| format!("{error:?}"))
}

const fn limits(width: Width, streams: u8) -> Limits {
    Limits {
        roles: Roles::one(Role::Station).with(Role::Ap),
        bands: [Some(BandLimit {
            width,
            modes: Modes::ALL,
            power_dbm: 23,
        }); 3],
        streams,
        random_scan: true,
    }
}

fn profile(caps: Capabilities, limits: Limits) -> Result<Profile, String> {
    Profile::new(caps, limits).map_err(|error| format!("{error:?}"))
}

fn band(profile: Profile, band: Band) -> Result<BandProfile, String> {
    profile
        .bands()
        .find(|p| p.band() == band)
        .ok_or_else(|| format!("missing {band:?}"))
}

#[test]
fn legacy_rates_and_channel_inventory_share_native_geometry() -> Result<(), String> {
    let profile = profile(caps(3, 2, [1; 4])?, limits(Width::Mhz160, 2))?;
    assert_eq!(profile.mac(), MAC);
    assert_eq!(profile.antenna_mask(), 3);
    assert!(profile.random_scan());
    assert_eq!(
        legacy::RATES.map(legacy::Rate::fixed_word),
        [0, 1, 2, 3, 75, 79, 74, 78, 73, 77, 72, 76]
    );
    assert_eq!(
        legacy::RATES.map(legacy::Rate::hardware),
        [0, 1, 2, 3, 267, 271, 266, 270, 265, 269, 264, 268]
    );
    assert_eq!(
        legacy::RATES.map(legacy::Rate::short),
        [4, 5, 6, 7, 267, 271, 266, 270, 265, 269, 264, 268]
    );
    for slot in 0..=u8::MAX {
        assert_eq!(
            legacy::fixed(slot),
            if (14..=25).contains(&slot) {
                Some(legacy::RATES[usize::from(slot - 14)])
            } else {
                None
            }
        );
    }
    for (band, expected, rates) in [
        (Band::Ghz2, 14, 12),
        (Band::Ghz5, 28, 8),
        (Band::Ghz6, 59, 8),
    ] {
        let p = self::band(profile, band)?;
        let channels = p.channels().collect::<Vec<_>>();
        assert_eq!(channels.len(), expected);
        assert!(channels.windows(2).all(|c| c[0].number < c[1].number));
        assert_eq!(
            channels,
            regulatory::primary_channels(band).collect::<Vec<_>>()
        );
        assert_eq!(p.rates().len(), rates);
        assert_eq!(
            p.rates()
                .iter()
                .filter(|r| r.modulation == Modulation::Cck)
                .count(),
            if band == Band::Ghz2 { 4 } else { 0 }
        );
        assert_eq!(p.power_dbm(), 23);
    }
    assert_eq!(
        profile.bands().map(|b| b.channels().count()).sum::<usize>(),
        regulatory::MAX_CHANNELS
    );
    Ok(())
}

#[test]
fn exact_baseline_and_role_fields() -> Result<(), String> {
    let profile = profile(caps(3, 2, [1; 4])?, limits(Width::Mhz160, 2))?;
    let five = band(profile, Band::Ghz5)?;
    let ht = five.ht().ok_or("missing HT")?;
    assert_eq!(ht.cap, 0x9f3);
    assert_eq!(ht.density, 0);
    assert_eq!(ht.factor, 3);
    assert_eq!(ht.mcs, [255, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
    let vht = five.vht().ok_or("missing VHT")?;
    assert_eq!(vht.mcs, [0xfa, 0xff, 0, 0, 0xfa, 0xff, 0, 0]);
    assert_eq!(vht.cap & 0x64, 0x64);
    let sta = five.he(Role::Station).ok_or("missing HE")?;
    assert_eq!(sta.mac, [1, 8, 0, 0x1a, 0x40, 0]);
    assert_eq!(
        sta.phy,
        [0x4c, 0x70, 0xce, 0x12, 0x6d, 0xc0, 0xb3, 6, 0x4c, 0x3f, 0]
    );
    assert_eq!(
        sta.mcs,
        [
            0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 255, 255, 255, 255
        ]
    );
    assert_eq!(&sta.ppe[..7], &[0x79, 0x1c, 0xc7, 0x71, 0x1c, 0xc7, 0x71]);
    assert!(sta.ppe[7..].iter().all(|b| *b == 0));
    let ap = five.he(Role::Ap).ok_or("missing AP HE")?;
    assert_eq!(ap.mac, [1, 0, 8, 0x1a, 0x44, 0x10]);
    assert_eq!(ap.phy, [0x0c, 0x20, 0xce, 0x12, 0, 0, 0xa0, 0, 0, 0x0c, 0]);
    assert!(five.he(Role::P2pClient).is_none());
    let eht = five.eht(Role::Station).ok_or("missing EHT")?;
    assert_eq!(eht.mac, [3, 0]);
    assert_eq!(eht.phy, [0xe8, 0x0d, 9, 0xfe, 0x10, 0x61, 0x3c, 0x36, 0]);
    assert_eq!(eht.mcs, [0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0, 0, 0]);
    let two = band(profile, Band::Ghz2)?;
    assert_eq!(two.ht().ok_or("missing HT")?.density, 3);
    assert!(two.vht().is_none());
    assert_eq!(two.he(Role::Station).ok_or("missing HE")?.phy[0], 0x22);
    let six = band(profile, Band::Ghz6)?;
    assert!(six.ht().is_none() && six.vht().is_none());
    assert_eq!(
        six.he(Role::Station).ok_or("missing HE")?.six_ghz,
        [0xb8, 0x30]
    );
    Ok(())
}

fn validate_maps(p: BandProfile, nss: u8) -> Result<(), String> {
    let width = p.he_width();
    for role in [Role::Station, Role::Ap] {
        let he = p.he(role).ok_or("missing HE")?;
        assert_eq!(he.phy[0] & 8 != 0, width == Width::Mhz160);
        assert_eq!(&he.mcs[8..], &[255; 4]);
        for (index, map) in he.mcs[..8].as_chunks::<2>().0.iter().enumerate() {
            let map = u16::from_le_bytes([map[0], map[1]]);
            for stream in 0..8 {
                let actual = (map >> (stream * 2)) & 3;
                let expected = if stream < nss && (index < 2 || width == Width::Mhz160) {
                    2
                } else {
                    3
                };
                assert_eq!(actual, expected);
            }
        }
        let ru_count = match width {
            Width::Mhz20 => 1,
            Width::Mhz40 => 2,
            Width::Mhz80 => 3,
            Width::Mhz160 => 4,
        };
        assert_eq!(he.ppe[0] & 7, nss - 1);
        assert_eq!((he.ppe[0] >> 3) & 0xf, (1 << ru_count) - 1);
        for at in 7..200 {
            let value = he.ppe[at / 8] >> (at % 8) & 1;
            let expected = u8::from(at < 7 + usize::from(nss) * ru_count * 6 && (at - 7) % 6 >= 3);
            assert_eq!(value, expected, "PPE bit {at}");
        }
        let eht = p.eht(role).ok_or("missing EHT")?;
        let count = if width == Width::Mhz160 {
            6
        } else if width == Width::Mhz20 && role == Role::Station {
            4
        } else {
            3
        };
        for (index, value) in eht.mcs.into_iter().enumerate() {
            assert_eq!(value, if index < count { nss | (nss << 4) } else { 0 });
        }
        assert_eq!(eht.phy[0] & 2, 0);
        assert_eq!(eht.phy[1] & 0xe0, 0);
        assert_eq!(eht.phy[2] & 0xc0, 0);
        assert_eq!(eht.phy[7] & 0x48, 0);
    }
    Ok(())
}

#[test]
fn all_contiguous_widths_and_stream_counts() -> Result<(), String> {
    for firmware_width in 0..=6 {
        let maximum = Width::from_firmware(firmware_width).ok_or("unknown width")?;
        for firmware_nss in 1..=8 {
            for frontend_width in WIDTHS {
                for frontend_nss in 1..=4 {
                    let profile = profile(
                        caps(firmware_width, firmware_nss, [1; 4])?,
                        limits(frontend_width, frontend_nss),
                    )?;
                    let nss = firmware_nss.min(frontend_nss);
                    assert_eq!(profile.antenna_mask(), (1 << nss) - 1);
                    for p in profile.bands() {
                        assert!(p.width() <= maximum && p.width() <= frontend_width);
                        assert_eq!(p.flags() & flags::NO_320, flags::NO_320);
                        assert_eq!(p.flags() & flags::NO_160 != 0, p.width() < Width::Mhz160);
                        assert_eq!(p.flags() & flags::NO_80 != 0, p.width() < Width::Mhz80);
                        assert_eq!(p.he_width(), p.width().for_he(p.band()));
                        validate_maps(p, nss)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn optional_modes_and_directional_coding() -> Result<(), String> {
    for mask in 0_u8..16 {
        let coding = core::array::from_fn(|i| (mask >> i) & 1);
        let caps = caps(3, 2, coding)?;
        let profile = profile(caps, limits(Width::Mhz160, 2))?;
        for p in profile.bands() {
            let he = p.he(Role::Station).ok_or("missing HE")?;
            assert_eq!(he.phy[1] & 0x20 != 0, coding[1] != 0);
            assert_eq!(he.phy[2] & 4 != 0, coding[2] != 0);
            assert_eq!(he.phy[2] & 8 != 0, coding[3] != 0);
            assert_eq!(he.mcs[0] & 3, 1 + coding[1]);
            assert_eq!(he.mcs[2] & 3, 1 + coding[0]);
            assert_eq!(p.eht(Role::Station).is_some(), caps.phy.ldpc());
            if !caps.phy.ldpc() {
                assert_eq!(p.he_width(), Width::Mhz20);
            }
        }
    }
    let mut caps = caps(3, 2, [1; 4])?;
    caps.phy.he = None;
    caps.phy.eht = Some(1);
    let profile = profile(caps, limits(Width::Mhz160, 2))?;
    assert_eq!(profile.bands().count(), 2);
    assert!(
        profile
            .bands()
            .all(|b| !b.modes().contains(Mode::He) && !b.modes().contains(Mode::Eht))
    );
    Ok(())
}

#[test]
fn unsupported_boot_or_frontend_inventory_is_not_invented() -> Result<(), String> {
    let mut caps = caps(3, 2, [1; 4])?;
    let mut limits = limits(Width::Mhz160, 2);
    caps.mac = None;
    assert_eq!(Profile::new(caps, limits), Err(Error::Mac));
    caps.mac = Some(MAC);
    caps.phy.max_bw = 7;
    assert_eq!(Profile::new(caps, limits), Err(Error::Geometry));
    caps.phy.max_bw = 3;
    limits.streams = 0;
    assert_eq!(Profile::new(caps, limits), Err(Error::Geometry));
    limits.streams = 2;
    limits.bands = [None; 3];
    assert_eq!(Profile::new(caps, limits), Err(Error::NoBand));
    limits.bands[1] = Some(BandLimit {
        width: Width::Mhz160,
        modes: Modes::LEGACY.with(Mode::Ht),
        power_dbm: 18,
    });
    limits.roles = Roles::one(Role::P2pClient);
    let profile = profile(caps, limits)?;
    let band = band(profile, Band::Ghz5)?;
    assert_eq!(profile.bands().count(), 1);
    assert_eq!(band.width(), Width::Mhz40);
    assert!(band.vht().is_none() && band.he(Role::P2pClient).is_none());
    assert_eq!(band.power_dbm(), 18);
    assert_eq!(
        band.flags() & (flags::NO_HE | flags::NO_EHT),
        flags::NO_HE | flags::NO_EHT
    );
    Ok(())
}

#[test]
fn he_only_24ghz_without_ldpc_is_twenty_mhz() -> Result<(), String> {
    let mut caps = caps(3, 2, [0, 1, 1, 1])?;
    caps.phy.ht = 0;
    let p = band(profile(caps, limits(Width::Mhz160, 2))?, Band::Ghz2)?;
    assert_eq!(p.width(), Width::Mhz20);
    assert_eq!(p.he_width(), Width::Mhz20);
    assert!(p.ht().is_none());
    assert_eq!(
        p.flags() & (flags::NO_HT40_PLUS | flags::NO_HT40_MINUS),
        flags::NO_HT40_PLUS | flags::NO_HT40_MINUS
    );
    Ok(())
}

#[test]
fn physical_spectrum_is_exact_union_of_enabled_primary_intervals() -> Result<(), String> {
    for mask in 1..8u8 {
        let mut qualified = limits(Width::Mhz160, 2);
        for (i, band) in qualified.bands.iter_mut().enumerate() {
            if mask & (1 << i) == 0 {
                *band = None;
            }
        }
        let profile = profile(caps(3, 2, [1; 4])?, qualified)?;
        let ranges = profile.spectral_ranges().collect::<Vec<_>>();
        let centers = profile
            .bands()
            .flat_map(BandProfile::channels)
            .filter_map(wireless_ieee80211::channel::Channel::frequency_khz)
            .collect::<Vec<_>>();
        assert_ne!(ranges, []);
        assert!(ranges.windows(2).all(|pair| pair[0].1 < pair[1].0));
        for &frequency in &centers {
            assert!(
                ranges.iter().any(|&(low, high)| {
                    low <= frequency - 10_000 && high >= frequency + 10_000
                })
            );
        }
        // Every point in the union comes from an actual primary interval.
        // Include boundaries and the gaps between physical band groups.
        for point in (2_390_000..=7_135_000).step_by(1000) {
            assert_eq!(
                ranges
                    .iter()
                    .any(|&(low, high)| low <= point && point <= high),
                centers
                    .iter()
                    .any(|&center| center.abs_diff(point) <= 10_000)
            );
        }
    }
    Ok(())
}

#[test]
fn management_rate_selection_matches_band_basic_rate_inventory() {
    use wireless_mt7925::regulatory::Phy;
    assert_eq!(legacy::management_slot(Band::Ghz2, 0x11), Some(14));
    assert_eq!(legacy::management_slot(Band::Ghz2, 0x10), Some(18));
    assert_eq!(legacy::management_slot(Band::Ghz5, 0x04), Some(20));
    assert_eq!(legacy::management_slot(Band::Ghz6, 0x15), Some(26));
    assert_eq!(legacy::management_slot(Band::Ghz5, 0x100), None);
    assert_eq!(legacy::management_slot(Band::Ghz2, 0), None);
    assert_eq!(legacy::fixed_phy(14), Some(Phy::Cck));
    assert_eq!(legacy::fixed_phy(18), Some(Phy::Ofdm));
    assert_eq!(legacy::fixed_phy(26), Some(Phy::He));
    assert_eq!(legacy::fixed_phy(27), None);
}

#[test]
fn physical_frequency_resolution_never_confuses_bands() {
    // All supported primary centers, independently specified by IEEE
    // channel ranges and spacing. In particular 5995 MHz is 6 GHz ch9,
    // not the arithmetic 5 GHz ch199.
    let inventory = [
        (Band::Ghz2, 1, 13, 1, 2_407_000),
        (Band::Ghz5, 36, 64, 4, 5_000_000),
        (Band::Ghz5, 100, 144, 4, 5_000_000),
        (Band::Ghz5, 149, 177, 4, 5_000_000),
        (Band::Ghz6, 1, 233, 4, 5_950_000),
    ];
    let mut expected = std::collections::BTreeMap::new();
    expected.insert(
        2_484_000,
        Channel {
            band: Band::Ghz2,
            number: 14,
        },
    );
    for (band, first, last, step, base) in inventory {
        for number in (first..=last).step_by(step) {
            assert!(
                expected
                    .insert(base + u32::from(number) * 5_000, Channel { band, number })
                    .is_none()
            );
        }
    }
    for frequency in
        (2_400_000..=7_125_000)
            .step_by(5_000)
            .chain([2_484_000, 5_995_001, 0, u32::MAX])
    {
        assert_eq!(
            regulatory::primary_from_frequency_khz(frequency),
            expected.get(&frequency).copied(),
            "{frequency} kHz"
        );
    }
}
