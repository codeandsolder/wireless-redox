// SPDX-License-Identifier: GPL-2.0-only
#[expect(
    dead_code,
    reason = "shared fixture also provides unrelated BSS test scenarios"
)]
#[path = "bss/fixture.rs"]
mod fixture;

use fixture::{PEER, TestResult, cache, checked, frame, meta, wiphys};
use wireless_cfg80211::{
    dispatch::bss,
    regulatory::{ChannelDef, NetworkEvidence, PowerClass, Width, network::NetworkAdvertisement},
};
use wireless_ieee80211::channel::{Band, Channel};

const fn channel(band: Band, number: u16) -> Channel {
    Channel { band, number }
}

fn evidence(
    primary: Channel,
    ies: &[u8],
    width: Width,
    center: u32,
    now: u64,
) -> TestResult<NetworkEvidence> {
    let mut store = cache(wiphys()?[0], 4)?;
    let mut bytes = frame(PEER, Some(b"network"), true, 1)?;
    bytes.extend(ies);
    let id = checked(store.inform(
        bytes,
        meta(100, primary.frequency_khz().ok_or("frequency")?),
    ))?
    .id;
    let view = store.view(id, 100).ok_or("view")?;
    let ap = checked(NetworkAdvertisement::parse(view.latest(), primary))?;
    let used = checked(ChannelDef::new(primary, width, center, None, 0))?;
    checked(ap.evidence(used, now))
}

fn he6(primary: u8, control: u8, center: u8, second: u8) -> Vec<u8> {
    vec![
        255, 12, 36, 0, 0, 2, 0, 0, 0, primary, control, center, second, 0,
    ]
}

#[test]
fn legacy_and_wide_country_limits_and_expiry() -> TestResult {
    let primary = channel(Band::Ghz5, 48);
    let mut ies = vec![61, 22, 48, 3];
    ies.extend([0; 20]);
    ies.extend([191, 12, 4, 0, 0, 0]);
    ies.extend([0; 8]);
    ies.extend([192, 5, 1, 42, 50, 0, 0]);
    ies.extend([7, 6, b'P', b'L', b' ', 36, 8, 23, 32, 1, 4]);
    ies.extend([195, 5, 3, 40, 38, 36, 20]);
    let narrow = evidence(primary, &ies, Width::Mhz80, 5_210_000, 101)?;
    assert_eq!(narrow.class, PowerClass::Legacy);
    assert_eq!(narrow.limits.eirp_mbm, Some(1800));
    assert_eq!(narrow.expires_ms, 100 + bss::MAX_AGE_MS);
    let wide = evidence(primary, &ies, Width::Mhz160, 5_250_000, 101)?;
    assert_eq!(wide.limits.eirp_mbm, Some(1000));
    assert!(evidence(primary, &ies, Width::Mhz80, 5_210_000, narrow.expires_ms).is_err());
    assert!(evidence(primary, &ies, Width::Mhz80, 5_230_000, 101).is_err());
    let legacy = evidence(channel(Band::Ghz2, 1), &[], Width::Legacy20, 2_412_000, 101)?;
    assert_eq!(legacy.class, PowerClass::Legacy);
    Ok(())
}

#[test]
fn six_ghz_power_class_and_default_category() -> TestResult {
    let primary = channel(Band::Ghz6, 5);
    for (control, class) in [
        (0, PowerClass::Lpi),
        (8, PowerClass::Standard),
        (16, PowerClass::Vlp),
        (24, PowerClass::Lpi),
        (32, PowerClass::Standard),
        (64, PowerClass::Standard),
    ] {
        let mut ies = he6(5, control | 2, 7, 0);
        assert!(evidence(primary, &ies, Width::Mhz80, 5_985_000, 101).is_err());
        ies.extend([195, 2, 0x40 | 0x18, 1]);
        assert!(evidence(primary, &ies, Width::Mhz80, 5_985_000, 101).is_err());
        ies.extend([195, 2, 24, 250]); // -3 dBm/MHz for default clients
        let actual = evidence(primary, &ies, Width::Mhz80, 5_985_000, 101)?;
        assert_eq!(actual.class, class);
        assert_eq!(actual.limits.psd_mbm_mhz, Some(-300));
    }
    let mut invalid = he6(5, 0x28 | 2, 7, 0);
    invalid.extend([195, 2, 24, 0]);
    assert!(evidence(primary, &invalid, Width::Mhz80, 5_985_000, 101).is_err());
    Ok(())
}

#[test]
fn eht_psd_extension_reorders_he_group_and_ignores_outside_selected_segment() -> TestResult {
    let primary = channel(Band::Ghz6, 41);
    let mut ies = he6(41, 2, 39, 0);
    // EHT 320 MHz, with the HE 80 MHz group in the third quarter.
    ies.extend([255, 9, 106, 1, 0, 0, 0, 0, 4, 47, 31]);
    // HE group has four entries; extension lists the other twelve in
    // increasing frequency order. The first eight lie outside used 160.
    ies.extend([195, 18, 0x18 | 3, 8, 10, 12, 14, 12]);
    ies.extend([246; 8]);
    ies.extend([6, 8, 10, 12]);
    let selected = evidence(primary, &ies, Width::Mhz160, 6_185_000, 101)?;
    assert_eq!(selected.limits.psd_mbm_mhz, Some(300));
    let full = evidence(primary, &ies, Width::Mhz320, 6_105_000, 101)?;
    assert_eq!(full.limits.psd_mbm_mhz, Some(-500));
    ies.pop();
    assert!(evidence(primary, &ies, Width::Mhz160, 6_185_000, 101).is_err());
    Ok(())
}

#[test]
fn stale_and_conflicting_wire_observations_cannot_qualify() -> TestResult {
    let primary = channel(Band::Ghz6, 5);
    let mut store = cache(wiphys()?[0], 4)?;
    let mut old = frame(PEER, Some(b"network"), true, 1)?;
    old.extend(he6(5, 2, 7, 0));
    old.extend([195, 2, 24, 20]);
    let id = checked(store.inform(old, meta(100, 5_975_000)))?.id;
    let mut latest = frame(PEER, Some(b"network"), false, 2)?;
    latest.extend(he6(5, 16 | 2, 7, 0));
    latest.extend([195, 2, 24, 2]);
    checked(store.inform(latest, meta(200, 5_975_000)))?;
    let view = store.view(id, 201).ok_or("view")?;
    let used = checked(ChannelDef::new(primary, Width::Mhz80, 5_985_000, None, 0))?;
    let actual =
        checked(checked(NetworkAdvertisement::parse(view.latest(), primary))?.evidence(used, 201))?;
    assert_eq!(actual.class, PowerClass::Vlp);
    assert_eq!(actual.limits.psd_mbm_mhz, Some(100));
    assert_eq!(actual.expires_ms, 200 + bss::MAX_AGE_MS);
    assert!(NetworkAdvertisement::parse(view.latest(), channel(Band::Ghz6, 1)).is_err());
    let mut duplicate = he6(5, 2, 7, 0);
    duplicate.extend(he6(5, 2, 7, 0));
    duplicate.extend([195, 2, 24, 2]);
    assert!(evidence(primary, &duplicate, Width::Mhz80, 5_985_000, 201).is_err());
    Ok(())
}

#[test]
fn primary_contiguous_uses_aligned_unpunctured_original_segment() -> TestResult {
    for number in (1..=61).step_by(4) {
        let primary = channel(Band::Ghz6, number);
        let full = checked(ChannelDef::new(primary, Width::Mhz320, 6_105_000, None, 0))?;
        for width in [
            Width::Mhz20,
            Width::Mhz40,
            Width::Mhz80,
            Width::Mhz160,
            Width::Mhz320,
        ] {
            let selected = checked(full.primary_contiguous(width))?;
            assert_eq!(selected.width(), width);
            assert_eq!(selected.primary(), primary);
            assert_eq!(full.compatible(selected), Some(full));
        }
    }
    let primary = channel(Band::Ghz6, 5);
    // Primary 5 in the first 80 MHz; the puncture excludes one of
    // the other subchannels in that 80 MHz but not its primary 40.
    let full = checked(ChannelDef::new(
        primary,
        Width::Mhz160,
        6_025_000,
        None,
        0x4,
    ))?;
    let selected = checked(full.primary_contiguous(Width::Mhz160))?;
    assert_eq!(selected.width(), Width::Mhz40);
    assert_eq!(selected.center_khz(), 5_965_000);
    assert_eq!(selected.punctured(), 0);
    assert_eq!(full.compatible(selected), Some(full));

    let primary = channel(Band::Ghz5, 36);
    let split = checked(ChannelDef::new(
        primary,
        Width::Mhz80P80,
        5_210_000,
        Some(5_530_000),
        0,
    ))?;
    let selected = checked(split.primary_contiguous(Width::Mhz160))?;
    assert_eq!(selected.width(), Width::Mhz80);
    assert_eq!(selected.center_khz(), 5_210_000);
    assert_eq!(selected.second_khz(), None);
    assert_eq!(split.compatible(selected), Some(split));
    Ok(())
}
