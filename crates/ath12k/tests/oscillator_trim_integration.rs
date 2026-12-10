// SPDX-License-Identifier: GPL-2.0-only
//! Wire vectors and original-image diagnostic namespace evidence.

use core::num::NonZeroU64;
use wireless_ath12k::{
    ce_hw::Chip,
    diagnostic_catalog::{Identifier, Profile},
    oscillator_trim::{
        Codes, Scope,
        diagnostic::{DumpRequest, Error, Origin, Record, Report},
    },
    transport::{BootIdentity, Radio, VifTarget},
};
use wireless_mac80211::telemetry::{Clock, Stamp};

const ONE: NonZeroU64 = NonZeroU64::MIN;
const TWO: NonZeroU64 = ONE.saturating_add(1);
const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: ONE,
        generation: TWO,
    },
    firmware_pdev: 0,
};
const STAMP: Stamp = Stamp {
    clock: Clock {
        domain: TWO,
        hz: ONE.saturating_add(999_999),
    },
    ticks: 0x1234,
};

const fn dictionary(id: u32) -> Identifier {
    Identifier::DictionaryId(id)
}

const fn embedded(id: u32) -> Identifier {
    Identifier::EmbeddedOrdinal(id)
}

struct Fixture {
    chip: Chip,
    digest: &'static str,
    ids: [Identifier; 3],
    max_output: u32,
}

const FIXTURES: [Fixture; 4] = [
    Fixture {
        chip: Chip::Ipq5332,
        digest: "b8e70d08d134f678c4047706eb3471534f099b2911241adcf33efb68771df8e2",
        ids: [dictionary(7581), dictionary(7582), dictionary(7583)],
        max_output: 511,
    },
    Fixture {
        chip: Chip::Qcn6432,
        digest: "fd962cd077de828d79fe841c1b3e2a72b8d8dadddcf44773fbb0915c19d47cf4",
        ids: [dictionary(7842), dictionary(7843), dictionary(7844)],
        max_output: 1023,
    },
    Fixture {
        chip: Chip::Ipq5332,
        digest: "e6393d201ab084f11bb891efe558e6431d50bdc259b9e8c1b22e54323c0f1f3c",
        ids: [embedded(7075), embedded(7076), embedded(7077)],
        max_output: 511,
    },
    Fixture {
        chip: Chip::Qcn6432,
        digest: "5048f644f4c8a7aae0ff24ab362ceb86ede2cd9fd12a813cb6ebbbb4540d0fd1",
        ids: [embedded(7329), embedded(7330), embedded(7331)],
        max_output: 1023,
    },
];

fn profile(f: &Fixture) -> Result<Profile, Error> {
    Profile::from_digest(f.chip, f.digest).map_err(|_| Error::Scope)
}

const fn origin(chip: Chip) -> Origin {
    Origin {
        radio: RADIO,
        chip,
        collector: ONE,
        stamp: STAMP,
    }
}

const fn scope(chip: Chip) -> Scope {
    Scope {
        radio: RADIO,
        phy: TWO,
        collector: ONE,
        chip,
    }
}

const TARGET: VifTarget = VifTarget {
    radio: RADIO,
    vdev: 0xa5,
    incarnation: TWO,
};

#[test]
fn exact_stock_host_encoder_vector_for_all_four_dispatch_tables() -> Result<(), Error> {
    // Independent wire layout from stock send_unit_test_cmd_tlv and the
    // four module / HALPHY / PHY-zero / register-dump dispatch paths.
    let expected = [
        0x03, 0xf0, 0x01, 0x00, // WMI command 0x1f003
        0x10, 0x00, 0x47, 0x01, // fixed 16-byte body
        0xa5, 0x00, 0x00, 0x00, // admitted VDEV
        0x43, 0x00, 0x00, 0x00, // HALPHY module
        0x03, 0x00, 0x00, 0x00, // three words
        0x78, 0x56, 0x34, 0x12, // original token, not echoed
        0x0c, 0x00, 0x10, 0x00, // array of three u32s
        0x01, 0x00, 0x00, 0x00, // HALPHY register dump
        0x00, 0x00, 0x00, 0x00, // local PHY zero
        0x04, 0x00, 0x00, 0x00, // XTAL read-only selector
    ];
    for f in &FIXTURES {
        let request = DumpRequest::new(scope(f.chip), profile(f)?, TARGET, 0x1234_5678)?;
        assert_eq!(request.encode(), expected);
        assert_eq!(request.scope(), scope(f.chip));
        assert_eq!(request.profile(), profile(f)?);
        assert_eq!(request.target(), TARGET);
        assert_eq!(request.token(), 0x1234_5678);
    }
    Ok(())
}

#[test]
fn vdev_narrowing_and_cross_boot_or_profile_are_rejected() -> Result<(), Error> {
    let f = &FIXTURES[0];
    let p = profile(f)?;
    let s = scope(f.chip);
    for vdev in [0, 255] {
        assert!(DumpRequest::new(s, p, VifTarget { vdev, ..TARGET }, 0).is_ok());
    }
    for vdev in [256, 511, u32::MAX] {
        assert_eq!(
            DumpRequest::new(s, p, VifTarget { vdev, ..TARGET }, 0),
            Err(Error::VdevRange)
        );
    }
    for radio in [
        Radio {
            firmware_pdev: 1,
            ..RADIO
        },
        Radio {
            boot: BootIdentity {
                generation: ONE,
                ..RADIO.boot
            },
            ..RADIO
        },
        Radio {
            boot: BootIdentity {
                device: TWO,
                ..RADIO.boot
            },
            ..RADIO
        },
    ] {
        assert_eq!(
            DumpRequest::new(s, p, VifTarget { radio, ..TARGET }, 0),
            Err(Error::Scope)
        );
    }
    assert_eq!(
        DumpRequest::new(scope(Chip::Qcn6432), p, TARGET, 0),
        Err(Error::Scope)
    );
    Ok(())
}

#[test]
fn every_descriptor_retains_origin_and_distinguishes_register_from_ram_bdf() -> Result<(), Error> {
    for f in &FIXTURES {
        let p = profile(f)?;
        let o = origin(f.chip);
        let physical = Report::decode(p, f.ids[0], o, &[4, 422, 38])?;
        assert_eq!(physical.profile, p);
        assert_eq!(physical.identifier, f.ids[0]);
        assert_eq!(physical.origin, o);
        assert_eq!(
            physical.record,
            Record::RegisterDump(Codes {
                input: 422,
                output: 38
            })
        );
        let bdf = Report::decode(p, f.ids[1], o, &[422, 38, 7])?;
        assert_eq!(
            bdf.record,
            Record::FirmwareBdf {
                codes: Codes {
                    input: 422,
                    output: 38
                },
                reported_ppm: 7,
            }
        );
        assert_ne!(bdf.record, physical.record);
        assert_eq!(
            Report::decode(p, f.ids[2], o, &[384, 40, 32768])?.record,
            Record::FirmwareBdf {
                codes: Codes {
                    input: 384,
                    output: 40
                },
                reported_ppm: i16::MIN,
            }
        );
        // Zero output is a valid logged value, not evidence of getter success.
        assert_eq!(
            Report::decode(p, f.ids[0], o, &[4, 0, 0])?.record,
            Record::RegisterDump(Codes {
                input: 0,
                output: 0
            })
        );
    }
    Ok(())
}

#[test]
fn exact_catalog_namespace_and_argument_count_are_required() -> Result<(), Error> {
    for f in &FIXTURES {
        let p = profile(f)?;
        let o = origin(f.chip);
        for id in f.ids {
            let wrong_namespace = match id {
                Identifier::DictionaryId(n) => embedded(n),
                Identifier::EmbeddedOrdinal(n) => dictionary(n),
            };
            assert_eq!(
                Report::decode(p, wrong_namespace, o, &[4, 0, 0]),
                Err(Error::Identifier)
            );
            for words in [&[][..], &[4][..], &[4, 0][..], &[4, 0, 0, 0][..]] {
                assert_eq!(Report::decode(p, id, o, words), Err(Error::ArgumentCount));
            }
        }
        let other_chip = match f.chip {
            Chip::Ipq5332 => Chip::Qcn6432,
            Chip::Qcn6432 => Chip::Ipq5332,
        };
        assert_eq!(
            Report::decode(p, f.ids[0], origin(other_chip), &[4, 0, 0]),
            Err(Error::Scope)
        );
        for other in FIXTURES.iter().filter(|other| other.digest != f.digest) {
            for id in other.ids {
                assert_eq!(Report::decode(p, id, o, &[4, 0, 0]), Err(Error::Identifier));
            }
        }
    }
    Ok(())
}

#[test]
fn physical_width_and_full_bdf_representation_are_independent() -> Result<(), Error> {
    for f in &FIXTURES {
        let p = profile(f)?;
        let o = origin(f.chip);
        assert_eq!(
            Report::decode(p, f.ids[0], o, &[4, 1023, f.max_output])?.record,
            Record::RegisterDump(Codes {
                input: 1023,
                output: u16::try_from(f.max_output).map_err(|_| Error::CodeRange)?,
            })
        );
        for words in [[4, 1024, 0], [4, 0, f.max_output + 1], [4, u32::MAX, 0]] {
            assert_eq!(
                Report::decode(p, f.ids[0], o, &words),
                Err(Error::CodeRange)
            );
        }
        for selector in [0, 3, 5, u32::MAX] {
            assert_eq!(
                Report::decode(p, f.ids[0], o, &[selector, 0, 0]),
                Err(Error::Selector)
            );
        }
        let bdf = Report::decode(p, f.ids[1], o, &[65535, 65535, 32767])?;
        assert_eq!(
            bdf.record,
            Record::FirmwareBdf {
                codes: Codes {
                    input: u16::MAX,
                    output: u16::MAX
                },
                reported_ppm: i16::MAX,
            }
        );
        for words in [[65536, 0, 0], [0, 65536, 0]] {
            assert_eq!(
                Report::decode(p, f.ids[1], o, &words),
                Err(Error::CodeRange)
            );
        }
        for magnitude in [32768, 65535, u32::MAX] {
            assert_eq!(
                Report::decode(p, f.ids[1], o, &[0, 0, magnitude]),
                Err(Error::PpmRange)
            );
        }
        for magnitude in [0, 32769, 65535, u32::MAX] {
            assert_eq!(
                Report::decode(p, f.ids[2], o, &[0, 0, magnitude]),
                Err(Error::PpmRange)
            );
        }
    }
    Ok(())
}
