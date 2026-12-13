// SPDX-License-Identifier: GPL-2.0-only
use wireless_ath12k::radio_profile::{BandProfile, Error};
use wireless_ieee80211::channel::Band;

#[path = "support/radio_profile.rs"]
mod fixture;
use fixture::{check, inventory};

#[test]
fn discovery_owns_matching_phy_and_eht_not_another_mode() -> Result<(), String> {
    let caps = inventory(0, true)?;
    assert_eq!(
        (
            caps.radio.mode(),
            caps.radio.phy(),
            caps.radio.pdev(),
            caps.radio.hw_link()
        ),
        (4, 2, 42, 128)
    );
    assert_eq!(
        caps.phy.he_mac,
        [[0x1234_abcd, 0xcafe], [0x1122_3344, 0xbeef]]
    );
    assert_eq!(caps.phy.he_phy[1][0], 0x1234_56fe);
    assert_eq!(caps.phy.nss_ratio, 5);
    for service in [8, 98, 289, 247] {
        assert!(caps.services.contains(service));
    }
    assert_eq!(caps.eht.ok_or("EHT")?.mac_5g[0], 0xabcd_ef01);
    assert!(inventory(1, true).is_err());
    assert!(inventory(2, true).is_err());
    let missing = inventory(3, true)?;
    assert!(missing.eht.is_none());
    assert_eq!(
        BandProfile::new(&missing, Band::Ghz5, true),
        Err(Error::MissingEht)
    );
    assert!(check(BandProfile::new(&missing, Band::Ghz5, false))?.is_some());
    Ok(())
}

#[test]
fn profiles_derive_asymmetric_streams_and_band_specific_widths() -> Result<(), String> {
    let caps = inventory(0, true)?;
    let low = check(BandProfile::new(&caps, Band::Ghz2, true))?.ok_or("low band")?;
    let mid = check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("mid band")?;
    let high = check(BandProfile::new(&caps, Band::Ghz6, true))?.ok_or("high band")?;
    assert_eq!(low.antennas, [0x50, 0x80]);
    assert_eq!(mid.antennas, [0x55, 0xa2]);
    assert_eq!(low.channels().count(), 14);
    assert_eq!(mid.channels().count(), 28);
    assert_eq!(high.channels().count(), 60);
    assert_eq!(low.rates().len(), 12);
    assert_eq!(high.rates().len(), 8);
    assert_eq!(low.ht.ok_or("HT")?.mcs[..4], [255, 0, 0, 0]);
    assert!(low.vht.is_none());
    assert!(high.ht.is_none() && high.vht.is_none());
    let he = high.he.ok_or("HE")?;
    assert_eq!(he.mac, [0x44, 0, 0x22, 0x11, 0xef, 0xbe]);
    assert_eq!(he.phy[0], 0x0c);
    assert_eq!(
        he.mcs,
        [
            0xea, 0xff, 0xaa, 0xff, 0xea, 0xff, 0xaa, 0xff, 0xff, 0xff, 0xff, 0xff
        ]
    );
    assert_eq!(
        high.eht.ok_or("EHT")?.mcs,
        [0x55, 0x44, 0x33, 0x66, 0x55, 0x44, 0x77, 0x66, 0x55]
    );
    assert!(!low.supports_width(80));
    assert!(mid.supports_width(160));
    assert!(!mid.supports_width(320));
    assert!(high.supports_width(320));
    let no_eht = check(BandProfile::new(&caps, Band::Ghz6, false))?.ok_or("no EHT")?;
    assert!(!no_eht.supports_width(320));
    assert!(no_eht.eht.is_none());
    Ok(())
}

#[test]
fn half_ratio_and_board_regulatory_gate_are_independent() -> Result<(), String> {
    let mut caps = inventory(0, false)?;
    caps.phy.nss_ratio = 1;
    let mid = check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("mid band")?;
    let he = mid.he.ok_or("HE")?;
    assert_eq!(he.mcs[4..8], [0xfe, 0xff, 0xfa, 0xff]);
    assert!(!mid.permits_region(5855, 40, 1));
    assert!(!mid.permits_region(5855, 40, 0));
    assert!(mid.permits_region(5855, 40, 2));
    assert!(mid.permits_region(5815, 40, 1));
    let caps = inventory(0, true)?;
    let mid = check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("mid band")?;
    assert!(mid.permits_region(5855, 40, 1));
    Ok(())
}

#[test]
fn invalid_ppe_does_not_overrun_or_publish_a_partial_element() -> Result<(), String> {
    let mut caps = inventory(0, true)?;
    caps.phy.he_phy[0][1] |= 0x80 << 16;
    caps.phy.he_ppe[0][0] = 8;
    caps.phy.he_ppe[0][1] = 1;
    assert_eq!(BandProfile::new(&caps, Band::Ghz2, true), Err(Error::Ppe));
    caps.phy.he_ppe[0][0] = 0;
    caps.phy.he_ppe[0][1] = 16;
    assert_eq!(BandProfile::new(&caps, Band::Ghz2, true), Err(Error::Ppe));
    caps.phy.he_ppe[0][1] = 1;
    let mut eht = caps.eht.ok_or("EHT")?;
    eht.phy_2g[1] |= 8 << 8;
    eht.ppe_2g[0] = 0;
    eht.ppe_2g[1] = 32;
    caps.eht = Some(eht);
    assert_eq!(BandProfile::new(&caps, Band::Ghz2, true), Err(Error::Ppe));
    Ok(())
}

#[test]
fn monitor_tuning_selects_actual_generation_and_clamps_firmware_power() -> Result<(), String> {
    use wireless_ath12k::{
        monitor_channel::Request,
        regulatory_policy::{Access, Limits},
        wmi_regulatory::Modulation,
    };
    use wireless_ieee80211::channel::Channel;
    let caps = inventory(0, true)?;
    let profile = check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("5 GHz")?;
    let request = Request {
        primary: Channel {
            band: Band::Ghz5,
            number: 36,
        },
        center_mhz: 5210,
        width_mhz: 80,
        max_power: 30,
        max_reg_power: 33,
        max_antenna_gain: 8,
        passive: false,
        radar: false,
    };
    let limits = Limits {
        power_half_dbm: 39,
        antenna_half_dbi: 9,
        access: Access::Radar,
        modulation: Modulation::He,
        eht: true,
    };
    for (modulation, eht, mode) in [
        (Modulation::He, true, 26),
        (Modulation::He, false, 18),
        (Modulation::Vht, false, 10),
    ] {
        let tuning =
            check(request.qualified_tuning(caps.radio, &profile, limits, modulation, eht))?;
        let channel = tuning.profile.channel;
        assert_eq!(channel.mode, mode);
        assert_eq!(
            (
                channel.max_power,
                channel.max_reg_power,
                channel.max_antenna_gain
            ),
            (19, 19, 4)
        );
        assert_eq!(channel.flags, (1 << 7) | (1 << 10));
    }
    assert!(
        request
            .qualified_tuning(caps.radio, &profile, limits, Modulation::Ht, false)
            .is_err()
    );
    let high = check(BandProfile::new(&caps, Band::Ghz6, true))?.ok_or("6 GHz")?;
    let request = Request {
        primary: Channel {
            band: Band::Ghz6,
            number: 1,
        },
        center_mhz: 6105,
        width_mhz: 320,
        ..request
    };
    assert!(
        request
            .qualified_tuning(caps.radio, &high, limits, Modulation::He, false)
            .is_err()
    );
    let tuning = check(request.qualified_tuning(caps.radio, &high, limits, Modulation::He, true))?;
    assert_eq!(tuning.profile.channel.mode, 30);
    Ok(())
}

#[test]
fn boot_inventory_is_atomic_ordered_and_bound_to_physical_radio() -> Result<(), String> {
    use core::num::NonZeroU64;
    use wireless_ath12k::radio_profile::BootBands;
    const ALL: [Band; 3] = [Band::Ghz2, Band::Ghz5, Band::Ghz6];

    let caps = inventory(0, true)?;
    let bands = check(BootBands::new(&caps, true, &ALL))?;
    assert_eq!(bands.radio().boot, caps.boot);
    assert_eq!(bands.radio().firmware_pdev, 42);
    assert_eq!(
        bands.bands().map(BandProfile::band).collect::<Vec<_>>(),
        [Band::Ghz2, Band::Ghz5, Band::Ghz6]
    );
    assert!(bands.band(Band::Ghz6).ok_or("6 GHz")?.supports_width(320));
    assert_eq!(
        bands.spectral_ranges().collect::<Vec<_>>(),
        [
            (2_402_000, 2_494_000),
            (5_170_000, 5_330_000),
            (5_490_000, 5_730_000),
            (5_735_000, 5_895_000),
            (5_925_000, 7_125_000),
        ]
    );

    let mut next = caps;
    next.boot.generation = NonZeroU64::new(caps.boot.generation.get() + 1).ok_or("generation")?;
    let restricted = check(BootBands::new(&next, false, &ALL))?;
    assert_ne!(bands.radio(), restricted.radio());
    assert!(restricted.bands().all(|band| band.eht.is_none()));
    assert_eq!(
        bands
            .bands()
            .flat_map(BandProfile::channels)
            .collect::<Vec<_>>(),
        restricted
            .bands()
            .flat_map(BandProfile::channels)
            .collect::<Vec<_>>()
    );

    let missing = inventory(3, true)?;
    assert_eq!(BootBands::new(&missing, true, &ALL), Err(Error::MissingEht));
    assert!(BootBands::new(&missing, false, &ALL).is_ok());
    Ok(())
}

#[test]
fn wave7_projects_only_the_wired_front_end() -> Result<(), String> {
    use wireless_ath12k::{
        ce_hw::Chip,
        radio_profile::{BootBands, UnqualifiedRf, Wave7Rf},
    };
    let caps = inventory(0, true)?;
    for (chip, id, expected) in [
        (Chip::Ipq5332, None, Band::Ghz2),
        (Chip::Qcn6432, Some(0x53), Band::Ghz5),
        (Chip::Qcn6432, Some(0x91), Band::Ghz6),
    ] {
        let rf = check(Wave7Rf::from_board(chip, id))?;
        let bands = check(BootBands::new(&caps, true, &[rf.band()]))?;
        assert_eq!(
            bands.bands().map(BandProfile::band).collect::<Vec<_>>(),
            [expected]
        );
        assert!(bands.band(expected).is_some());
        assert_eq!(bands.radio().boot, caps.boot);
    }
    for id in [None, Some(0), Some(0xff), Some(u32::MAX), Some(0x9153)] {
        assert_eq!(Wave7Rf::from_board(Chip::Qcn6432, id), Err(UnqualifiedRf));
    }
    assert_eq!(BootBands::new(&caps, true, &[]), Err(Error::Geometry));
    Ok(())
}

#[test]
fn discovery_projects_role_specific_phy_without_changing_original() -> Result<(), String> {
    use wireless_cfg80211::inventory::capability::Role;
    let mut caps = inventory(0, true)?;
    // Set each role-sensitive field so that clearing a bit is observable.
    caps.phy.he_mac[1] = [u32::MAX; 2];
    caps.phy.he_phy[1] = [u32::MAX; 3];
    // Do not request malformed PPE data.
    caps.phy.he_phy[1][1] &= !(0x80 << 16);
    let mut raw = caps.eht.ok_or("EHT")?;
    raw.mac_5g = [u32::MAX; 2];
    raw.phy_5g = [u32::MAX; 3];
    raw.phy_5g[1] &= !(8 << 8);
    caps.eht = Some(raw);
    let profile = check(BandProfile::new(&caps, Band::Ghz6, true))?.ok_or("6 GHz")?;
    let original = profile;
    let (ap, ap_eht) = profile.role_phy(Role::Ap).ok_or("AP")?;
    let (sta, sta_eht) = profile.role_phy(Role::Station).ok_or("STA")?;
    let (mesh, mesh_eht) = profile.role_phy(Role::Mesh).ok_or("mesh")?;
    assert_eq!(ap.mac[2] & 0x10, 0);
    assert_eq!(ap.phy[3] & 3, 0);
    assert_ne!(ap.phy[9] & 8, 0);
    assert_eq!(sta.mac[0] & 6, 2);
    assert_ne!(sta.phy[9] & 4, 0);
    assert_eq!(mesh.mac[0] & 6, 0);
    assert_eq!(mesh.phy[2] & 0xc0, 0);
    assert_eq!(mesh.phy[9] & 0x3f, 0);
    let ap_eht = ap_eht.ok_or("AP EHT")?;
    let sta_eht = sta_eht.ok_or("STA EHT")?;
    let mesh_eht = mesh_eht.ok_or("mesh EHT")?;
    assert_eq!(ap_eht.phy[0] & 4, 0);
    assert_eq!(ap_eht.phy[4] & 1, 0);
    assert_eq!(ap_eht.phy[5] & 2, 0);
    assert_eq!(sta_eht.phy[7] & 0x7e, 0);
    assert_eq!(mesh_eht.mac[0] & 1, 0);
    assert_eq!(mesh_eht.phy[3] & 0xd4, 0);
    assert_eq!(ap_eht.mcs_bytes(&ap, true).len(), 9);
    assert_eq!(sta_eht.mcs_bytes(&sta, false).len(), 9);
    assert_eq!(sta_eht.ppe_bytes().ok_or("PPE")?, []);
    assert!(profile.role_phy(Role::Monitor).is_none());
    assert_eq!(profile, original);
    Ok(())
}

#[test]
fn eht_wire_extents_exclude_padding_and_preserve_packed_thresholds() -> Result<(), String> {
    use wireless_cfg80211::inventory::capability::Role;
    let mut caps = inventory(0, true)?;
    caps.phy.he_phy[0][0] &= !0x0e;
    let mut raw = caps.eht.ok_or("EHT")?;
    raw.phy_2g[1] |= 8 << 8;
    raw.ppe_2g[0] = 1; // two spatial streams
    raw.ppe_2g[1] = 5; // two RU indices
    raw.ppe_2g[2] = 0x12345;
    raw.ppe_2g[3] = 0x54321;
    caps.eht = Some(raw);
    let profile = check(BandProfile::new(&caps, Band::Ghz2, true))?.ok_or("2 GHz")?;
    let (ap, eht) = profile.role_phy(Role::Ap).ok_or("AP")?;
    let eht = eht.ok_or("EHT")?;
    assert_eq!(eht.mcs_bytes(&ap, true).len(), 3);
    assert_eq!(eht.mcs_bytes(&ap, false).len(), 4);
    let ppe = eht.ppe_bytes().ok_or("PPE")?;
    assert_eq!(ppe.len(), 5); // ceil((9 + 2 * 2 * 6) / 8)
    assert_eq!(ppe[0], 0x51);
    let mut invalid = eht;
    invalid.ppe[..2].copy_from_slice(&0x01ffu16.to_le_bytes());
    assert_eq!(invalid.ppe_bytes(), None);
    Ok(())
}

#[test]
fn board_channel_is_narrowed_by_each_boot_waveform() -> Result<(), String> {
    use wireless_cfg80211::regulatory::{DfsRegions, RadioChannel, RadioFeatures, Restrictions};
    use wireless_ieee80211::channel::Channel;
    let caps = inventory(0, true)?;
    let high = check(BandProfile::new(&caps, Band::Ghz6, true))?.ok_or("6 GHz")?;
    let entry = RadioChannel {
        channel: Channel {
            band: Band::Ghz6,
            number: 1,
        },
        max_bw_khz: 320_000,
        ofdm_bw_khz: 160_000,
        he_bw_khz: 320_000,
        eht_bw_khz: 320_000,
        restrictions: Restrictions::NO_IR,
        features: RadioFeatures::CCK
            .union(RadioFeatures::NONCONTIGUOUS)
            .union(RadioFeatures::RADAR)
            .union(RadioFeatures::PUNCTURING),
        radar_regions: DfsRegions::NONE,
    };
    let qualified = high.qualify_channel(entry).ok_or("channel")?;
    assert_eq!(
        (
            qualified.ofdm_bw_khz,
            qualified.he_bw_khz,
            qualified.eht_bw_khz
        ),
        (0, 160_000, 320_000)
    );
    assert!(!qualified.features.contains(RadioFeatures::CCK));
    assert!(!qualified.features.contains(RadioFeatures::NONCONTIGUOUS));
    assert!(qualified.features.contains(RadioFeatures::RADAR));
    assert_eq!(qualified.restrictions, entry.restrictions);
    let no_eht = check(BandProfile::new(&caps, Band::Ghz6, false))?.ok_or("6 GHz")?;
    let qualified = no_eht.qualify_channel(entry).ok_or("channel")?;
    assert_eq!((qualified.max_bw_khz, qualified.eht_bw_khz), (160_000, 0));
    assert!(!qualified.features.contains(RadioFeatures::PUNCTURING));
    let narrow = high
        .qualify_channel(RadioChannel {
            max_bw_khz: 40_000,
            ..entry
        })
        .ok_or("channel")?;
    assert_eq!(
        (narrow.max_bw_khz, narrow.he_bw_khz, narrow.eht_bw_khz),
        (40_000, 40_000, 40_000)
    );
    assert!(
        high.qualify_channel(RadioChannel {
            channel: Channel {
                band: Band::Ghz5,
                number: 36
            },
            ..entry
        })
        .is_none()
    );
    let mut mid = check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("5 GHz")?;
    mid.vht.as_mut().ok_or("VHT")?.cap &= !0xc;
    let qualified = mid
        .qualify_channel(RadioChannel {
            channel: Channel {
                band: Band::Ghz5,
                number: 36,
            },
            ..entry
        })
        .ok_or("channel")?;
    assert_eq!(
        (
            qualified.max_bw_khz,
            qualified.ofdm_bw_khz,
            qualified.he_bw_khz,
            qualified.eht_bw_khz
        ),
        (160_000, 80_000, 160_000, 160_000)
    );
    Ok(())
}

#[test]
fn switched_external_frontend_retains_both_physical_channel_inventories() {
    use wireless_ath12k::radio_profile::Wave7Rf;
    use wireless_ieee80211::channel::Channel;

    let five: Vec<_> = Wave7Rf::External5.physical_channels().collect();
    let six: Vec<_> = Wave7Rf::External6.physical_channels().collect();
    assert_eq!(five, six);
    assert_eq!(five.len(), 88);
    for channel in [
        Channel {
            band: Band::Ghz5,
            number: 52,
        },
        Channel {
            band: Band::Ghz5,
            number: 144,
        },
        Channel {
            band: Band::Ghz6,
            number: 2,
        },
        Channel {
            band: Band::Ghz6,
            number: 233,
        },
    ] {
        assert!(five.contains(&channel));
    }
    assert!(five.iter().all(|channel| channel.band != Band::Ghz2));
    let integrated: Vec<_> = Wave7Rf::Integrated.physical_channels().collect();
    assert_eq!(integrated.len(), 14);
    assert!(integrated.iter().all(|channel| channel.band == Band::Ghz2));
}
