// SPDX-License-Identifier: GPL-2.0-only
//! Loader digest and offline capture catalog selection.

use wireless_ath12k::{
    ce_hw::Chip,
    diagnostic_catalog::{Error, Profile, Release},
};

const KNOWN: [(Chip, Release, &str); 4] = [
    (
        Chip::Ipq5332,
        Release::Stock,
        "b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2",
    ),
    (
        Chip::Qcn6432,
        Release::Stock,
        "fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4",
    ),
    (
        Chip::Ipq5332,
        Release::Wbe,
        "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c",
    ),
    (
        Chip::Qcn6432,
        Release::Wbe,
        "5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1",
    ),
];

fn binary(hex: &str) -> Result<[u8; 32], std::num::ParseIntError> {
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * index..2 * index + 2], 16)?;
    }
    Ok(digest)
}

#[test]
fn loaded_digest_selects_the_exact_catalog_for_its_physical_chip() -> Result<(), String> {
    for (chip, release, hex) in KNOWN {
        let digest = binary(hex).map_err(|error| error.to_string())?;
        let profile = Profile::from_sha256(chip, digest).map_err(|error| format!("{error:?}"))?;
        assert_eq!((profile.chip(), profile.release()), (chip, release));
        assert_eq!(Profile::from_digest(chip, hex), Ok(profile));
        let other_chip = match chip {
            Chip::Ipq5332 => Chip::Qcn6432,
            Chip::Qcn6432 => Chip::Ipq5332,
        };
        assert_eq!(
            Profile::from_sha256(other_chip, digest),
            Err(Error::UnknownImage)
        );
        // A changed bit anywhere in the original measurement must not be
        // accepted on either physical member as the original catalog.
        for index in 0..digest.len() {
            for bit in 0..8 {
                let mut changed = digest;
                changed[index] ^= 1 << bit;
                for target in [chip, other_chip] {
                    assert_eq!(
                        Profile::from_sha256(target, changed),
                        Err(Error::UnknownImage)
                    );
                }
            }
        }
        assert_eq!(
            Profile::from_sha256(chip, [0; 32]),
            Err(Error::UnknownImage)
        );
    }
    Ok(())
}

#[test]
fn offline_digest_requires_canonical_exact_hexadecimal() {
    for (chip, _, hex) in KNOWN {
        for malformed in [
            hex.to_uppercase(),
            hex[1..].to_string(),
            format!("0x{hex}"),
            format!("{hex}\n"),
            format!("z{}", &hex[1..]),
            format!("é{}", &hex[2..]),
        ] {
            assert_eq!(
                Profile::from_digest(chip, &malformed),
                Err(Error::UnknownImage)
            );
        }
    }
}
