// SPDX-License-Identifier: GPL-2.0-only
//! Loader digest and offline capture catalog selection.

use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    diagnostic_catalog::{Error, LoadedImage, Profile, Release},
    transport::BootIdentity,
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

#[test]
fn loaded_image_requires_original_extent_and_load_geometry() -> Result<(), String> {
    // Lengths and outer MDT hashes independently obtained from the four
    // original firmware files, not from the catalog implementation.
    let metadata = [
        (
            5_672_720,
            "b0a81930843be44738f32be1ffa653be9c499ee746c991eac2c82c60bf4c7872",
        ),
        (
            6_197_840,
            "57b8b17a92aad2c83b747f191fa173454802b29443bd6ec29bb59cecef3dc7e4",
        ),
        (
            5_760_288,
            "e1b51d636d3bec8e4e78b4f2cf28739c0a7c07c60dff11a382a15520e5eaac23",
        ),
        (
            6_281_200,
            "33b224ad0821ca4b23581d080e800124fa335df5a814673cdf2adcc347a632f1",
        ),
    ];
    for ((chip, release, payload), (file_bytes, header)) in KNOWN.into_iter().zip(metadata) {
        let boot = BootIdentity {
            device: NonZeroU64::MIN,
            generation: NonZeroU64::MIN,
        };
        let other_chip = match chip {
            Chip::Ipq5332 => Chip::Qcn6432,
            Chip::Qcn6432 => Chip::Ipq5332,
        };
        let image = LoadedImage {
            boot,
            chip,
            loadable_segments: 1,
            file_bytes,
            metadata_digest: binary(header).map_err(|error| error.to_string())?,
            payload_digest: binary(payload).map_err(|error| error.to_string())?,
        };
        let selected =
            Profile::from_loaded_image(boot, chip, &image).map_err(|error| format!("{error:?}"))?;
        assert_eq!(selected.release(), release);
        // Same known payload and byte count with any changed original
        // header must not select the original loaded-image catalog.
        for index in 0..image.metadata_digest.len() {
            for bit in 0..8 {
                let mut changed = image;
                changed.metadata_digest[index] ^= 1 << bit;
                assert_eq!(
                    Profile::from_loaded_image(boot, chip, &changed),
                    Err(Error::UnknownImage)
                );
            }
        }
        for changed in [
            LoadedImage {
                boot: BootIdentity {
                    device: NonZeroU64::MAX,
                    ..boot
                },
                ..image
            },
            LoadedImage {
                boot: BootIdentity {
                    generation: NonZeroU64::MAX,
                    ..boot
                },
                ..image
            },
            LoadedImage {
                chip: other_chip,
                ..image
            },
            LoadedImage {
                loadable_segments: 0,
                ..image
            },
            LoadedImage {
                loadable_segments: 2,
                ..image
            },
            LoadedImage {
                file_bytes: file_bytes - 1,
                ..image
            },
            LoadedImage {
                file_bytes: file_bytes.next_multiple_of(4096),
                ..image
            },
            LoadedImage {
                payload_digest: image.metadata_digest,
                ..image
            },
        ] {
            assert_eq!(
                Profile::from_loaded_image(boot, chip, &changed),
                Err(Error::UnknownImage)
            );
        }
    }
    Ok(())
}
