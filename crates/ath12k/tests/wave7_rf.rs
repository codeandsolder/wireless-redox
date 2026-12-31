// SPDX-License-Identifier: GPL-2.0-only
//! Synthetic wire inputs only; these are not device qualifications.
use wireless_ath12k::{
    regulatory_policy::{
        native::Evidence,
        wave7::{Error, Profile, RECORD_BYTES},
    },
    wmi_regulatory::Modulation,
};
use wireless_cfg80211::regulatory::{Limits, PowerEvidence};
use wireless_ieee80211::channel::{Band, Channel};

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
