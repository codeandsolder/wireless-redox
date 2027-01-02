// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic wire inputs only; these are not device qualifications.
use wireless_ath12k::{
    radio_profile::{BandProfile, Wave7Rf},
    regulatory_policy::{
        Environment,
        native::Evidence,
        wave7::{COMPANION_RECORD_BYTES, Error, Profile, RECORD_BYTES},
    },
    wmi_regulatory::Modulation,
};
use wireless_cfg80211::regulatory::{self as rf, Limits, PowerEvidence};
use wireless_ieee80211::channel::{Band, Channel};

#[path = "support/wave7_companion.rs"]
mod companion;
#[path = "support/radio_profile.rs"]
mod radio_fixture;

const KEY: [u8; 16] = [b'W', b'7', 1, 0, 0, 1, 2, 3, 4, 5, 0, 2, 3, 4, 5, 6];

fn sample() -> [u8; RECORD_BYTES] {
    let mut bytes = [0; RECORD_BYTES];
    bytes[..10].copy_from_slice(b"W7RF\x01\x01\x01\0PL");
    bytes[12..28].copy_from_slice(&KEY);
    for (out, value) in bytes[28..44]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([1700_i32, 1800, 300, 555])
    {
        out.copy_from_slice(&value.to_le_bytes());
    }
    bytes[44..].fill(42);
    bytes
}

#[test]
fn calibrated_scope_does_not_expand() -> Result<(), Error> {
    let mut input = sample();
    let profile = Profile::parse(&input, KEY)?;
    let channel = profile.channel().channel;
    assert_eq!(channel.frequency_khz(), Some(2_412_000));
    assert_eq!(profile.channel().he_bw_khz, 0);
    assert_eq!(profile.country().alpha2(), *b"PL");
    assert_eq!(profile.source(), &[42; 32]);
    assert_eq!(profile.rule().start_khz, 2_402_000);
    assert_eq!(profile.rule().end_khz, 2_422_000);
    let Some(Evidence::AllTx(power)) = profile.evidence(channel, Modulation::Ht) else {
        return Err(Error::Power);
    };
    assert_eq!(power.spreading(), 0);
    assert_eq!(profile.rule().limits.conducted(power), Ok(1245));
    assert_eq!(
        profile.evidence(channel, Modulation::Cck),
        Some(Evidence::AllTx(power))
    );
    assert_eq!(profile.evidence(channel, Modulation::He), None);
    assert_eq!(
        profile.evidence(
            Channel {
                number: 2,
                ..channel
            },
            Modulation::Ht
        ),
        None
    );
    assert_eq!(
        profile.evidence(
            Channel {
                band: Band::Ghz6,
                ..channel
            },
            Modulation::Ht
        ),
        None
    );
    input[5] = 2;
    let he = Profile::parse(&input, KEY)?;
    assert_eq!(he.channel().he_bw_khz, 20_000);
    assert_eq!(he.channel().eht_bw_khz, 0);
    assert_eq!(
        he.evidence(channel, Modulation::He),
        Some(Evidence::AllTx(power))
    );
    Ok(())
}

#[test]
fn malformed_unqualified_or_wrong_physical_radio() {
    let input = sample();
    for end in 0..RECORD_BYTES {
        assert_eq!(Profile::parse(&input[..end], KEY), Err(Error::Record));
    }
    for (index, value, reason) in [
        (4, 0, Error::Record),
        (5, 3, Error::Scope),
        (6, 14, Error::Scope),
        (7, 1, Error::Record),
        (9, b'l', Error::Scope),
        (10, 1, Error::Record),
        (12, 0, Error::Board),
        (27, 0, Error::Board),
    ] {
        let mut bad = input;
        bad[index] = value;
        assert_eq!(Profile::parse(&bad, KEY), Err(reason));
    }
    let mut bad = input;
    bad[8..10].copy_from_slice(b"00");
    assert_eq!(Profile::parse(&bad, KEY), Err(Error::Scope));
    bad = input;
    bad[44..].fill(0);
    assert_eq!(Profile::parse(&bad, KEY), Err(Error::Record));
    let mut external = KEY;
    external[3] = 1;
    bad = input;
    bad[12..28].copy_from_slice(&external);
    assert_eq!(Profile::parse(&bad, external), Err(Error::Board));
}

#[test]
fn wire_units_and_power_overflow_cannot_relax_an_envelope() {
    for (start, value) in [(28, 0_i32), (32, 6351), (36, -1), (40, 100), (40, i32::MAX)] {
        let mut input = sample();
        input[start..start + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(Profile::parse(&input, KEY), Err(Error::Power));
    }
}

fn stock() -> [u8; RECORD_BYTES] {
    let mut bytes = sample();
    bytes[4] = 2;
    for (out, value) in bytes[28..44]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([1400_i32, 2000, 40, 2])
    {
        out.copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

#[test]
fn controller_reference_requires_matching_program() -> Result<(), Error> {
    let profile = Profile::parse(&stock(), KEY)?;
    let Some(Evidence::AllTx(power)) = profile.evidence(profile.channel().channel, Modulation::Ht)
    else {
        return Err(Error::Power);
    };
    assert_eq!(
        power,
        PowerEvidence::Calibrated {
            reference_mbm: 2000,
            antenna_setting_mbi: 0
        }
    );
    let board = profile.rule().limits;
    assert!(board.conducted(power).is_err());
    let live = Limits {
        antenna_gain_mbi: Some(0),
        ..board
    };
    assert_eq!(live.conducted(power), Ok(1400));
    assert_eq!(power.spreading(), 0);
    assert_eq!(power.antenna_setting(live), 0);
    for incompatible in [
        Limits {
            eirp_mbm: Some(1900),
            ..live
        },
        Limits {
            eirp_mbm: Some(2100),
            ..live
        },
        Limits {
            antenna_gain_mbi: Some(100),
            ..live
        },
        Limits {
            psd_mbm_mhz: Some(1000),
            ..live
        },
        Limits {
            conducted_mbm: Some(2100),
            ..live
        },
        Limits {
            conducted_mbm: None,
            ..live
        },
    ] {
        assert!(incompatible.conducted(power).is_err());
    }
    Ok(())
}

#[test]
fn controller_reference_is_limited_to_the_stock_channel_and_pdev() {
    for (offset, value) in [(6, 2), (8, b'D'), (9, b'T')] {
        let mut bytes = stock();
        bytes[offset] = value;
        assert_eq!(Profile::parse(&bytes, KEY), Err(Error::Scope));
    }
    for (offset, value) in [
        (28, 0_i32),
        (28, 1501),
        (28, 2100),
        (32, 1800),
        (36, 20),
        (40, 1),
    ] {
        let mut bytes = stock();
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(Profile::parse(&bytes, KEY), Err(Error::Power));
    }
}

#[test]
fn pin_binds_every_byte_and_requires_canonical_hex() {
    let digest = [0xab; 32];
    let pin = b"abababababababababababababababababababababababababababababababab";
    assert!(Profile::pins(&digest, pin));
    assert!(!Profile::pins(&digest, &pin[..63]));
    assert!(!Profile::pins(&digest, &[b'a'; 65]));
    assert!(!Profile::pins(&[0; 32], &[b'0'; 64]));
    for index in 0..64 {
        for bad in [b'F', b'A', b'B', b'x', b'0', 0] {
            let mut mutated = *pin;
            mutated[index] = bad;
            assert!(!Profile::pins(&digest, &mutated));
        }
    }
}

#[test]
fn companion_record_requires_original_factory_and_exact_scope() {
    let input = companion::record();
    assert_eq!(Profile::parse(&input, companion::KEY), Err(Error::Record));
    assert_eq!(Profile::parse_companion(&stock(), KEY), Err(Error::Record));
    assert_eq!(Profile::parse_companion(&input, KEY), Err(Error::Board));
    for end in 0..COMPANION_RECORD_BYTES {
        assert_eq!(
            Profile::parse_companion(&input[..end], companion::KEY),
            Err(Error::Record)
        );
    }
    for (offset, value, reason) in [
        (4, 2, Error::Record),
        (4, 4, Error::Scope),
        (5, 3, Error::Scope),
        (5, 1, Error::Scope),
        (6, 40, Error::Scope),
        (7, 0, Error::Scope),
        (7, 2, Error::Scope),
        (8, b'D', Error::Scope),
        (10, 0x91, Error::Board),
        (11, 0x80, Error::Board),
        (15, 0, Error::Board),
        (27, 0, Error::Board),
    ] {
        let mut bad = input;
        bad[offset] = value;
        assert_eq!(Profile::parse_companion(&bad, companion::KEY), Err(reason));
    }
    for (offset, value) in [
        (28, 1451_i32),
        (28, 2400),
        (32, 1300),
        (36, 27),
        (40, 50),
        (40, 12800),
    ] {
        let mut bad = input;
        bad[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(
            Profile::parse_companion(&bad, companion::KEY),
            Err(Error::Power)
        );
    }
    for (offset, mask) in [(76, 0_u32), (80, 0x1ff)] {
        let mut bad = input;
        bad[offset..offset + 4].copy_from_slice(&mask.to_le_bytes());
        assert_eq!(
            Profile::parse_companion(&bad, companion::KEY),
            Err(Error::Board)
        );
    }
}

#[test]
fn companion_admission_matches_original_ap_band_and_both_direction_masks() -> Result<(), String> {
    let record = radio_fixture::check(Profile::parse_companion(
        &companion::record(),
        companion::KEY,
    ))?;
    let caps = radio_fixture::inventory_with_masks(0, true, companion::MASKS)?;
    let five = radio_fixture::check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("5 GHz")?;
    let other = radio_fixture::inventory(0, true)?;
    let six = radio_fixture::check(BandProfile::new(&other, Band::Ghz6, true))?.ok_or("6 GHz")?;
    assert_eq!(record.rf(), Wave7Rf::External5);
    assert!(record.matches_boot(Wave7Rf::External5, &five));
    assert!(!record.matches_boot(Wave7Rf::Integrated, &five));
    assert!(!record.matches_boot(Wave7Rf::External6, &six));
    assert!(!record.matches_boot(Wave7Rf::External5, &six));
    let mut changed = five;
    changed.antennas = [5, 3];
    assert!(!record.matches_boot(Wave7Rf::External5, &changed));
    changed.antennas = [3, 5];
    assert!(!record.matches_boot(Wave7Rf::External5, &changed));
    changed = five;
    changed.ht = None;
    assert!(!record.matches_boot(Wave7Rf::External5, &changed));
    changed = five;
    changed.vht = None;
    assert!(!record.matches_boot(Wave7Rf::External5, &changed));
    changed = five;
    changed.he = None;
    assert!(!record.matches_boot(Wave7Rf::External5, &changed));
    let mut asymmetric = companion::record();
    asymmetric[80..84].copy_from_slice(&5_u32.to_le_bytes());
    let asymmetric = radio_fixture::check(Profile::parse_companion(&asymmetric, companion::KEY))?;
    changed = five;
    changed.antennas = [3, 5];
    assert!(asymmetric.matches_boot(Wave7Rf::External5, &changed));
    changed.antennas.reverse();
    assert!(!asymmetric.matches_boot(Wave7Rf::External5, &changed));
    let channel = record.channel().channel;
    let he = rf::Phy::He;
    let geometry = radio_fixture::check(rf::ChannelDef::new(
        channel,
        rf::Width::Mhz20,
        5_180_000,
        None,
        0,
    ))?;
    let wide = radio_fixture::check(rf::ChannelDef::new(
        channel,
        rf::Width::Mhz40,
        5_190_000,
        None,
        0,
    ))?;
    assert_eq!(channel.frequency_khz(), Some(5_180_000));
    assert_eq!(record.ap_phy(), he);
    assert_eq!(record.environment(), Environment::Indoor);
    assert_eq!(record.rule().restrictions, rf::Restrictions::INDOOR);
    assert!(record.allows_ap(geometry, he));
    assert!(!record.allows_ap(geometry, rf::Phy::Ofdm));
    assert!(!record.allows_ap(wide, he));
    assert!(record.evidence(channel, Modulation::Cck).is_none());
    assert!(
        record
            .evidence(
                Channel {
                    number: 40,
                    ..channel
                },
                Modulation::Legacy
            )
            .is_none()
    );
    assert_eq!(
        record.evidence(channel, Modulation::Vht),
        record.evidence(channel, Modulation::He)
    );
    Ok(())
}

#[test]
fn companion_he80_allows_only_the_measured_primary_and_operating_block() -> Result<(), String> {
    let board = radio_fixture::check(Profile::parse_companion(
        &companion::he80_record(),
        companion::KEY,
    ))?;
    let caps = radio_fixture::inventory_with_masks(0, true, companion::MASKS)?;
    let mut band =
        radio_fixture::check(BandProfile::new(&caps, Band::Ghz5, true))?.ok_or("5 GHz")?;
    let he = band.he.as_mut().ok_or("HE")?;
    he.phy[0] |= 4;
    assert!(board.matches_boot(Wave7Rf::External5, &band));
    band.he.as_mut().ok_or("HE")?.phy[0] &= !4;
    assert!(!board.matches_boot(Wave7Rf::External5, &band));
    let rule = board.rule();
    assert_eq!(
        (rule.start_khz, rule.end_khz, rule.max_bw_khz),
        (5_170_000, 5_250_000, 80_000)
    );
    let rows = board.channels().collect::<Vec<_>>();
    assert_eq!(
        rows.iter()
            .map(|row| row.channel.number)
            .collect::<Vec<_>>(),
        [36, 40, 44, 48]
    );
    for row in rows {
        assert_eq!(row.he_bw_khz, 80_000);
        assert!(board.evidence(row.channel, Modulation::He).is_some());
        assert!(board.evidence(row.channel, Modulation::Cck).is_none());
        let def = radio_fixture::check(rf::ChannelDef::new(
            row.channel,
            rf::Width::Mhz80,
            5_210_000,
            None,
            0,
        ))?;
        assert_eq!(board.allows_ap(def, rf::Phy::He), row.channel.number == 36);
        assert!(!board.allows_ap(def, rf::Phy::Ofdm));
        for width in [rf::Width::Mhz20, rf::Width::Mhz40] {
            let narrow = radio_fixture::check(def.primary_contiguous(width))?;
            assert!(!board.allows_ap(narrow, rf::Phy::He));
        }
    }
    let outside = Channel {
        band: Band::Ghz5,
        number: 52,
    };
    assert!(board.evidence(outside, Modulation::He).is_none());
    Ok(())
}

#[test]
fn missing_history_considers_only_possible_local_dfs_with_verified_fixed_domains()
-> Result<(), Error> {
    let profile = Profile::parse_companion(&companion::record(), companion::KEY)?;
    let pl = rf::Rule {
        start_khz: 5_150_000,
        end_khz: 5_250_000,
        max_bw_khz: 80_000,
        ..profile.rule()
    };
    let radar = |start_khz, end_khz| rf::Rule {
        start_khz,
        end_khz,
        max_bw_khz: 20_000,
        restrictions: rf::Restrictions::DFS,
        ..pl
    };
    let host = [pl, radar(5_250_000, 5_350_000), radar(5_470_000, 5_725_000)];
    let firmware = [pl, radar(5_935_000, 5_955_000)];
    let host = rf::Source::ordered(&host);
    let firmware = rf::Source::ordered(&firmware);
    let known: Vec<_> = profile.history_candidates(Some(host), firmware).collect();
    let numbers: Vec<_> = known
        .iter()
        .filter_map(|channel| (channel.band == Band::Ghz5).then_some(channel.number))
        .collect();
    assert_eq!(
        numbers,
        [
            52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144
        ]
    );
    assert!(known.iter().any(|channel| channel.band == Band::Ghz6));
    assert!(!known.contains(&profile.channel().channel));

    let incomplete = [rf::Rule {
        start_khz: 5_175_000,
        ..pl
    }];
    let missing = rf::Source::ordered(&incomplete);
    let full = profile.rf().physical_channels().count();
    assert_eq!(
        profile.history_candidates(Some(host), missing).count(),
        full
    );
    assert_eq!(profile.history_candidates(None, firmware).count(), full);
    let conflicting = [pl, radar(5_170_000, 5_190_000)];
    assert!(
        profile
            .history_candidates(Some(host), rf::Source::ordered(&conflicting))
            .any(|channel| channel == profile.channel().channel)
    );
    Ok(())
}
