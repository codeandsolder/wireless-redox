// SPDX-License-Identifier: GPL-2.0-only
//! Wire, geometry, lifecycle and evidence policy regressions.

use core::num::NonZeroU64;
use wireless_mac80211::{
    beamforming::*,
    telemetry::{Clock, Scope, Stamp},
};

fn nz(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap_or(NonZeroU64::MIN)
}

fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: nz(1),
            hz: nz(1_000_000_000),
        },
        ticks,
    }
}

fn identity() -> Identity {
    Identity {
        scope: Scope {
            device: nz(1),
            radio: nz(2),
            interface: Some(nz(3)),
            link: Some(nz(4)),
            peer: Some(nz(5)),
        },
        association: nz(6),
        channel: nz(7),
        capability: nz(8),
        owner: nz(9),
    }
}

const fn spec() -> ProfileSpec {
    ProfileSpec {
        format: Format::Vht,
        feedback: Feedback::Su,
        columns: 1,
        rows: 2,
        width_mhz: 20,
        grouping: 4,
        fine_codebook: false,
        coverage: Coverage::Vht,
        dialog: 63,
    }
}

fn geometry() -> Result<Geometry> {
    Geometry::from_control(Profile::new(spec())?)
}

fn request(started: u64) -> Result<Request> {
    Ok(Request {
        identity: identity(),
        geometry: geometry()?,
        started: stamp(started),
        timeout_ns: nz(100),
    })
}

#[test]
fn vht_fixture_crosses_every_possible_segment_boundary() -> Result<()> {
    // Nc=1, Nr=2, Ng=4, SU coarse codebook, first, token=63.
    let bytes = [
        0x08, 0x82, 0xfc, 0x80, 0x25, 0x7f, 0x11, 0x44, 0x23, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88,
    ];
    let Frame::Segment { control, payload } = Control::decode(Format::Vht, &bytes)? else {
        return Err(Error::Invalid);
    };
    assert_eq!(payload, &bytes[3..]);
    assert_eq!(control.profile().columns(), 1);
    assert_eq!(control.profile().rows(), 2);
    let g = Geometry::from_control(control.profile())?;
    assert_eq!(g.profile(), Profile::new(spec())?);
    assert_eq!(g.matrices(), 16);
    assert_eq!(g.len(), 13);
    assert!(control.first());
    assert_eq!(control.remaining(), 0);
    for split in 1..payload.len() {
        let mut segments = [&[][..]; SEGMENTS];
        segments[0] = &payload[..split];
        segments[1] = &payload[split..];
        let report = Report::new(g, segments)?;
        assert_eq!(report.average_snr_qdb(0), Some(-40));
        assert_eq!(report.average_snr_qdb(1), None);
        // Compare every angle to an independent bit-by-bit extraction.
        for matrix in 0..16 {
            for (ordinal, width, offset, kind, row) in
                [(0, 4, 0, AngleKind::Phi, 1), (1, 2, 4, AngleKind::Psi, 2)]
            {
                let mut value = 0;
                for bit in 0..width {
                    let source = 8 + matrix * 6 + offset + bit;
                    value |= u16::from((payload[source / 8] >> (source % 8)) & 1) << bit;
                }
                assert_eq!(
                    report.angle(matrix, ordinal),
                    Some(Angle {
                        kind,
                        row,
                        column: 1,
                        value
                    })
                );
            }
        }
        assert_eq!(report.angle(16, 0), None);
        assert_eq!(report.angle(0, 2), None);
        assert_eq!(report.delta_snr(0, 0), None);
    }
    Ok(())
}

#[test]
fn vht_all_dimension_codebook_width_combinations() -> Result<()> {
    // IEEE 802.11ac tone-count tables, also present in Wireshark 4.6.0.
    let counts = [[52, 30, 16], [108, 58, 30], [234, 122, 62], [468, 244, 124]];
    let exclusive = [[30, 16, 10], [58, 30, 16], [122, 62, 32], [244, 124, 64]];
    for (w, width_mhz) in [20, 40, 80, 160].into_iter().enumerate() {
        for (group, grouping) in [1, 2, 4].into_iter().enumerate() {
            for rows in 1..=8 {
                for columns in 1..=rows {
                    for fine_codebook in [false, true] {
                        for feedback in [Feedback::Su, Feedback::Mu] {
                            let profile = Profile::new(ProfileSpec {
                                width_mhz,
                                grouping,
                                rows,
                                columns,
                                fine_codebook,
                                feedback,
                                ..spec()
                            })?;
                            let geometry = Geometry::from_control(profile)?;
                            let pairs = usize::from(columns)
                                * (2 * usize::from(rows) - usize::from(columns) - 1)
                                / 2;
                            let bits_per_pair = match (feedback, fine_codebook) {
                                (Feedback::Su, false) => 6,
                                (Feedback::Su, true) => 10,
                                (Feedback::Mu, false) => 12,
                                (Feedback::Mu, true) => 16,
                                _ => return Err(Error::Invalid),
                            };
                            let delta = if feedback == Feedback::Mu {
                                exclusive[w][group]
                            } else {
                                0
                            };
                            assert_eq!(geometry.matrices(), counts[w][group]);
                            assert_eq!(geometry.snr_tones(), delta);
                            assert_eq!(
                                geometry.len(),
                                usize::from(columns)
                                    + (counts[w][group] * pairs * bits_per_pair).div_ceil(8)
                                    + (delta * usize::from(columns)).div_ceil(2)
                            );
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn he_and_eht_wideband_and_punctured_geometry() -> Result<()> {
    for (width_mhz, end, ng4, ng16) in [
        (20, 8, 64, 20),
        (40, 17, 122, 32),
        (80, 36, 250, 64),
        (160, 73, 500, 128),
    ] {
        for (grouping, count) in [(4, ng4), (16, ng16)] {
            let profile = Profile::new(ProfileSpec {
                format: Format::He,
                width_mhz,
                grouping,
                coverage: Coverage::He {
                    start: 0,
                    end,
                    disallowed: None,
                },
                ..spec()
            })?;
            assert_eq!(Geometry::from_control(profile)?.matrices(), count);
        }
    }
    // A middle 20 MHz subchannel and its adjacent central 26-tone RU.
    let profile = Profile::new(ProfileSpec {
        format: Format::He,
        width_mhz: 80,
        coverage: Coverage::He {
            start: 0,
            end: 36,
            disallowed: Some(2),
        },
        ..spec()
    })?;
    assert_eq!(Geometry::from_control(profile)?.matrices(), 182);
    // Explicit partial interval spanning the two 80 MHz halves.
    let profile = Profile::new(ProfileSpec {
        format: Format::He,
        width_mhz: 160,
        coverage: Coverage::He {
            start: 36,
            end: 37,
            disallowed: None,
        },
        ..spec()
    })?;
    assert_eq!(Geometry::from_control(profile)?.matrices(), 16);
    for (width_mhz, bitmap, ng4, ng16) in [
        (20, 2, 64, 20),
        (40, 6, 122, 32),
        (80, 30, 250, 66),
        (160, 510, 500, 132),
        (320, 511, 1000, 264),
        (320, 3, 122, 32),
    ] {
        for (grouping, count) in [(4, ng4), (16, ng16)] {
            let profile = Profile::new(ProfileSpec {
                format: Format::Eht,
                width_mhz,
                grouping,
                coverage: Coverage::Eht(bitmap),
                ..spec()
            })?;
            assert_eq!(Geometry::from_control(profile)?.matrices(), count);
        }
    }
    Ok(())
}

#[test]
fn reserved_control_and_cqi() -> Result<()> {
    assert_eq!(
        Control::decode(Format::Vht, &[0, 0x70, 0]),
        Ok(Frame::Empty)
    );
    assert_eq!(
        Control::decode(Format::Vht, &[0, 0x70, 0, 1]),
        Err(Error::Length)
    );
    assert_eq!(Control::decode(Format::Vht, &[0, 0]), Err(Error::Length));
    for malformed in [
        ProfileSpec {
            columns: 0,
            ..spec()
        },
        ProfileSpec {
            columns: 3,
            ..spec()
        },
        ProfileSpec {
            width_mhz: 320,
            ..spec()
        },
        ProfileSpec {
            dialog: 64,
            ..spec()
        },
        ProfileSpec {
            grouping: 16,
            ..spec()
        },
        ProfileSpec {
            coverage: Coverage::Eht(2),
            ..spec()
        },
        ProfileSpec {
            format: Format::He,
            coverage: Coverage::He {
                start: 0,
                end: 9,
                disallowed: None,
            },
            ..spec()
        },
        ProfileSpec {
            format: Format::Eht,
            width_mhz: 320,
            coverage: Coverage::Eht(510),
            ..spec()
        },
    ] {
        assert_eq!(Profile::new(malformed), Err(Error::Invalid));
    }
    // HE CQI Nc=2, feedback type 2, RU 0..1, token=63.
    let raw = 1_u64 | (2 << 10) | (1 << 23) | (63 << 30);
    let mut bytes = raw.to_le_bytes();
    bytes[5..].copy_from_slice(&[0x81, 0x30, 0xff]);
    let Frame::Segment { control, payload } = Control::decode(Format::He, &bytes)? else {
        return Err(Error::Invalid);
    };
    assert!(!control.first());
    assert_eq!(control.profile().feedback(), Feedback::Cqi);
    let g = Geometry::from_control(control.profile())?;
    assert_eq!(g.len(), 3);
    let mut segments = [&[][..]; SEGMENTS];
    segments[0] = payload;
    let report = Report::new(g, segments)?;
    assert_eq!(report.cqi(0, 0), Some(1));
    assert_eq!(report.cqi(0, 1), Some(2));
    assert_eq!(report.cqi(1, 0), Some(51));
    assert_eq!(report.cqi(1, 1), Some(63));
    assert_eq!(report.cqi_snr_db(0, 0), Some(23));
    assert_eq!(report.cqi_snr_db(1, 0), Some(9));
    assert_eq!(report.cqi_snr_db(1, 1), Some(21));
    assert_eq!(report.cqi(2, 0), None);
    assert_eq!(report.average_snr_qdb(0), None);
    assert_eq!(
        Control::new(control.profile(), 0, true),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn out_of_order_ownership_and_fences() -> Result<()> {
    let mut owner = Owner::<Vec<u8>>::new(identity())?;
    let request = request(10)?;
    let ticket = owner.begin(request)?;
    let profile = request.geometry.profile();
    assert_eq!(owner.begin(request), Err(Error::Busy));
    let payload: Vec<u8> = (0..13).collect();
    let first = Control::new(profile, 1, true)?;
    let last = Control::new(profile, 0, false)?;
    owner
        .segment(ticket, last, payload[5..].to_vec(), stamp(11))
        .map_err(|(e, _)| e)?;
    let duplicate = vec![44];
    assert_eq!(
        owner.segment(ticket, last, duplicate.clone(), stamp(12)),
        Err((Error::Busy, duplicate))
    );
    owner.status(ticket, Status::Success, stamp(13))?;
    assert_eq!(owner.outcome(ticket)?, None);
    assert_eq!(owner.finish(ticket).err(), Some(Error::State));
    owner
        .segment(ticket, first, payload[..5].to_vec(), stamp(14))
        .map_err(|(e, _)| e)?;
    assert_eq!(owner.outcome(ticket)?, Some(End::Measured));
    assert_eq!(owner.finish(ticket).err(), Some(Error::State));
    owner.dma_retired(ticket)?;
    let completion = owner.finish(ticket)?;
    assert_eq!(completion.report()?.average_snr_qdb(0), Some(88));
    let owners = completion.into_segments();
    assert_eq!(owners[0].as_deref(), Some(&payload[5..]));
    assert_eq!(owners[1].as_deref(), Some(&payload[..5]));
    let next = owner.begin(request)?;
    assert_ne!(ticket, next);
    assert_eq!(
        owner.status(ticket, Status::Rejected, stamp(15)),
        Err(Error::Stale)
    );
    assert_eq!(
        owner.segment(ticket, first, vec![1], stamp(15)),
        Err((Error::Stale, vec![1]))
    );
    owner.cancel(next)?;
    owner.dma_retired(next)?;
    assert_eq!(owner.finish(next)?.end(), End::Cancelled);
    Ok(())
}

#[test]
fn timeout_wrap_retune_and_partial_feedback() -> Result<()> {
    let mut owner = Owner::<Vec<u8>>::new(identity())?;
    let req = request(u64::MAX - 49)?;
    let profile = req.geometry.profile();
    let t = owner.begin(req)?;
    let later = Identity {
        channel: nz(10),
        ..identity()
    };
    assert_eq!(owner.reconfigure(later), Err(Error::Busy));
    let first = Control::new(profile, 1, true)?;
    let last = Control::new(profile, 0, false)?;
    owner
        .segment(t, first, vec![1], stamp(0))
        .map_err(|(e, _)| e)?;
    assert_eq!(
        owner.segment(t, last, vec![2; 12], stamp(50)),
        Err((Error::State, vec![2; 12]))
    );
    owner.status(t, Status::Success, stamp(51))?;
    assert_eq!(owner.outcome(t)?, Some(End::Timeout));
    owner.dma_retired(t)?;
    let completion = owner.finish(t)?;
    assert_eq!(completion.report().err(), Some(Error::State));
    assert_eq!(completion.into_segments()[1], Some(vec![1]));
    owner.reconfigure(later)?;
    assert_eq!(owner.begin(req), Err(Error::Stale));
    let t = owner.begin(Request {
        identity: later,
        started: stamp(52),
        ..req
    })?;
    owner.status(t, Status::Success, stamp(53))?;
    owner
        .segment(t, first, vec![1], stamp(54))
        .map_err(|(e, _)| e)?;
    owner.dma_retired(t)?;
    assert_eq!(owner.finish(t)?.end(), End::Invalid);
    Ok(())
}

#[test]
fn refresh_requires_measured_benefit_freshness_and_authority() -> Result<()> {
    let mut owner = Owner::<Vec<u8>>::new(identity())?;
    let req = request(100)?;
    let limits = Limits {
        minimum_interval: nz(10),
        maximum_age: nz(50),
        initial_backoff: nz(20),
        maximum_backoff: nz(40),
    };
    let mut policy = Refresh::new(identity(), req.geometry.profile(), Authority::Host, limits)?;
    let demand = Demand {
        saved_airtime: 20,
        sounding_airtime: nz(10),
        deadline_slack: Some(11),
        coherence: Some(nz(25)),
    };
    assert_eq!(policy.decide(stamp(100), demand)?, Decision::Refresh);
    assert_eq!(
        policy.decide(
            stamp(100),
            Demand {
                saved_airtime: 10,
                ..demand
            }
        )?,
        Decision::NotWorthwhile
    );
    assert_eq!(
        policy.decide(
            stamp(100),
            Demand {
                deadline_slack: Some(10),
                ..demand
            }
        )?,
        Decision::TooUrgent
    );
    let t = owner.begin(req)?;
    owner.status(t, Status::NoFeedback, stamp(101))?;
    owner.dma_retired(t)?;
    let failure = owner.finish(t)?;
    policy.observe(&failure, stamp(102))?;
    assert_eq!(policy.observe(&failure, stamp(102)), Err(Error::Stale));
    assert_eq!(policy.decide(stamp(121), demand)?, Decision::Deferred);
    assert_eq!(policy.decide(stamp(122), demand)?, Decision::Refresh);
    let t = owner.begin(Request {
        started: stamp(122),
        ..req
    })?;
    owner
        .segment(
            t,
            Control::new(req.geometry.profile(), 0, true)?,
            vec![0; req.geometry.len()],
            stamp(123),
        )
        .map_err(|(e, _)| e)?;
    owner.status(t, Status::Success, stamp(124))?;
    owner.dma_retired(t)?;
    policy.observe(&owner.finish(t)?, stamp(125))?;
    let measurement = policy
        .measurement(stamp(146), demand.coherence)?
        .ok_or(Error::State)?;
    assert_eq!(measurement.ticket(), t);
    assert_eq!(measurement.ticket().identity(), identity());
    assert_eq!(measurement.represented_streams(), Some(1));
    assert_eq!(measurement.average_snr_qdb(0), Some(88));
    assert!(measurement.supports_streams(core::num::NonZeroU8::MIN, 88));
    assert!(!measurement.supports_streams(core::num::NonZeroU8::MIN, 89));
    assert_eq!(policy.decide(stamp(146), demand)?, Decision::Fresh);
    assert_eq!(policy.decide(stamp(147), demand)?, Decision::Refresh);
    let firmware = Refresh::new(
        identity(),
        req.geometry.profile(),
        Authority::Firmware,
        limits,
    )?;
    assert_eq!(
        firmware.decide(stamp(147), demand)?,
        Decision::FirmwareOwned
    );
    Ok(())
}

// Physical frequency indices in US20220322348A1 tables 9 and 10
// (reproducing the HE tone-plan boundaries). Independent from production
// ordinal tables and inclusive intervals; no call into production geometry.
struct HeReference {
    width: u16,
    grouping: u8,
    starts: &'static [i16],
    ends: &'static [i16],
}

const HE_REFERENCE: [HeReference; 8] = [
    HeReference {
        width: 20,
        grouping: 4,
        starts: &[-122, -96, -68, -44, -16, 16, 40, 68, 96],
        ends: &[-96, -68, -40, -16, 16, 44, 68, 96, 122],
    },
    HeReference {
        width: 40,
        grouping: 4,
        starts: &[
            -244, -220, -192, -164, -136, -112, -84, -56, -32, 4, 28, 56, 84, 108, 136, 164, 192,
            216,
        ],
        ends: &[
            -216, -192, -164, -136, -108, -84, -56, -28, -4, 32, 56, 84, 112, 136, 164, 192, 220,
            244,
        ],
    },
    HeReference {
        width: 80,
        grouping: 4,
        starts: &[
            -500, -476, -448, -420, -392, -368, -340, -312, -288, -260, -232, -204, -180, -152,
            -124, -100, -72, -44, -16, 16, 44, 72, 96, 124, 152, 176, 204, 232, 260, 284, 312, 340,
            364, 392, 420, 448, 472,
        ],
        ends: &[
            -472, -448, -420, -392, -364, -340, -312, -284, -260, -232, -204, -176, -152, -124,
            -96, -72, -44, -16, 16, 44, 72, 100, 124, 152, 180, 204, 232, 260, 288, 312, 340, 368,
            392, 420, 448, 476, 500,
        ],
    },
    HeReference {
        width: 160,
        grouping: 4,
        starts: &[
            -1012, -988, -960, -932, -904, -880, -852, -824, -800, -772, -744, -716, -692, -664,
            -636, -612, -584, -556, -528, -496, -468, -440, -416, -388, -360, -336, -308, -280,
            -252, -228, -200, -172, -148, -120, -92, -64, -40, 12, 36, 64, 92, 120, 144, 172, 200,
            224, 252, 280, 308, 332, 360, 388, 412, 440, 468, 496, 528, 556, 584, 608, 636, 664,
            688, 716, 744, 772, 796, 824, 852, 876, 904, 932, 960, 984,
        ],
        ends: &[
            -984, -960, -932, -904, -876, -852, -824, -796, -772, -744, -716, -688, -664, -636,
            -608, -584, -556, -528, -496, -468, -440, -412, -388, -360, -332, -308, -280, -252,
            -224, -200, -172, -144, -120, -92, -64, -36, -12, 40, 64, 92, 120, 148, 172, 200, 228,
            252, 280, 308, 336, 360, 388, 416, 440, 468, 496, 528, 556, 584, 612, 636, 664, 692,
            716, 744, 772, 800, 824, 852, 880, 904, 932, 960, 988, 1012,
        ],
    },
    HeReference {
        width: 20,
        grouping: 16,
        starts: &[-122, -100, -68, -52, -20, 4, 36, 68, 84],
        ends: &[-84, -68, -36, -4, 20, 52, 68, 100, 122],
    },
    HeReference {
        width: 40,
        grouping: 16,
        starts: &[
            -244, -228, -196, -164, -148, -116, -84, -68, -36, 4, 20, 52, 84, 100, 132, 164, 180,
            212,
        ],
        ends: &[
            -212, -180, -164, -132, -100, -84, -52, -20, -4, 36, 68, 84, 116, 148, 164, 196, 228,
            244,
        ],
    },
    HeReference {
        width: 80,
        grouping: 16,
        starts: &[
            -500, -484, -452, -420, -404, -372, -340, -324, -292, -260, -244, -212, -180, -164,
            -132, -100, -84, -52, -20, 4, 36, 68, 84, 116, 148, 164, 196, 228, 260, 276, 308, 340,
            356, 388, 420, 436, 468,
        ],
        ends: &[
            -468, -436, -420, -388, -356, -340, -308, -276, -260, -228, -196, -164, -148, -116,
            -84, -68, -36, -4, 20, 52, 84, 100, 132, 164, 180, 212, 244, 260, 292, 324, 340, 372,
            404, 420, 452, 484, 500,
        ],
    },
    HeReference {
        width: 160,
        grouping: 16,
        starts: &[
            -1012, -996, -964, -932, -916, -884, -852, -836, -804, -772, -756, -724, -692, -676,
            -644, -612, -596, -564, -532, -508, -476, -444, -428, -396, -364, -348, -316, -284,
            -252, -236, -204, -172, -156, -124, -92, -76, -44, 12, 28, 60, 92, 108, 140, 172, 188,
            220, 252, 268, 300, 332, 348, 380, 412, 428, 460, 492, 516, 548, 580, 596, 628, 660,
            676, 708, 740, 772, 788, 820, 852, 868, 900, 932, 948, 980,
        ],
        ends: &[
            -980, -948, -932, -900, -868, -852, -820, -788, -772, -740, -708, -676, -660, -628,
            -596, -580, -548, -516, -492, -460, -428, -412, -380, -348, -332, -300, -268, -252,
            -220, -188, -172, -140, -108, -92, -60, -28, -12, 44, 76, 92, 124, 156, 172, 204, 236,
            252, 284, 316, 348, 364, 396, 428, 444, 476, 508, 532, 564, 596, 612, 644, 676, 692,
            724, 756, 772, 804, 836, 852, 884, 916, 932, 964, 996, 1012,
        ],
    },
];

fn reference_tones(width: u16, ng: u8) -> Vec<i16> {
    let edge = match (width, ng) {
        (20, 4) => 120,
        (20, _) => 116,
        (40, _) => 244,
        _ => 500,
    };
    let mut positive = (4..=edge).step_by(usize::from(ng)).collect::<Vec<i16>>();
    if width == 20 {
        positive.insert(0, 2);
        positive.push(122);
    }
    let tones = positive
        .iter()
        .rev()
        .map(|value| -*value)
        .chain(positive.iter().copied())
        .collect::<Vec<_>>();
    if width == 160 {
        tones
            .iter()
            .map(|value| value - 512)
            .chain(tones.iter().map(|value| value + 512))
            .collect()
    } else {
        tones
    }
}

const fn reference_puncture_mask(width: u16, tone: i16) -> u8 {
    if width == 20 {
        return 1;
    }
    if width == 40 {
        return if tone < 0 { 1 } else { 2 };
    }
    let (shift, tone) = if width == 160 {
        if tone < 0 {
            (0, tone + 512)
        } else {
            (4, tone - 512)
        }
    } else {
        (0, tone)
    };
    let mask = match tone {
        ..=-259 => 1,
        -258..=-17 => 2,
        -16..=16 => 6,
        17..=258 => 4,
        _ => 8,
    };
    mask << shift
}

#[test]
fn he_all_intervals_and_punctures_match_frequency_domain_oracle() -> Result<()> {
    for reference in HE_REFERENCE {
        let tones = reference_tones(reference.width, reference.grouping);
        let starts = reference
            .starts
            .iter()
            .map(|tone| tones.binary_search(tone).map_err(|_| Error::Invalid))
            .collect::<Result<Vec<_>>>()?;
        let ends = reference
            .ends
            .iter()
            .map(|tone| tones.binary_search(tone).map_err(|_| Error::Invalid))
            .collect::<Result<Vec<_>>>()?;
        let all = (1_u16 << (reference.width / 20)) - 1;
        for puncture in 0..all {
            let puncture = u8::try_from(puncture).map_err(|_| Error::Invalid)?;
            let mut prefix = vec![0];
            for tone in &tones {
                prefix.push(
                    prefix.last().copied().ok_or(Error::Invalid)?
                        + usize::from(
                            reference_puncture_mask(reference.width, *tone) & puncture == 0,
                        ),
                );
            }
            for (start, first) in starts.iter().copied().enumerate() {
                for (end, last) in ends.iter().copied().enumerate().skip(start) {
                    let profile = Profile::new(ProfileSpec {
                        format: Format::He,
                        width_mhz: reference.width,
                        grouping: reference.grouping,
                        coverage: Coverage::He {
                            start: u8::try_from(start).map_err(|_| Error::Invalid)?,
                            end: u8::try_from(end).map_err(|_| Error::Invalid)?,
                            disallowed: Some(puncture),
                        },
                        ..spec()
                    })?;
                    let expected = prefix[last + 1] - prefix[first];
                    let actual = Geometry::from_control(profile);
                    if expected == 0 {
                        assert_eq!(actual, Err(Error::Invalid));
                    } else {
                        assert_eq!(
                            actual?.matrices(),
                            expected,
                            "width={} ng={} start={start} end={end} puncture={puncture}",
                            reference.width,
                            reference.grouping
                        );
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn eht_control_mu_angles_and_delta_snr() -> Result<()> {
    // Nc=2 Nr=3, 80 MHz, Ng16, MU fine codebook, first, token=17,
    // partial BW bitmap 0b1111, resolution 0.
    let raw = 1_u64
        | (2 << 4)
        | (2 << 8)
        | (1 << 11)
        | (1 << 12)
        | (1 << 20)
        | (30 << 21)
        | (17 << 30)
        | (1 << 36);
    let mut bytes = raw.to_le_bytes();
    bytes[5] = 0xff;
    let Frame::Segment { control, .. } = Control::decode(Format::Eht, &bytes[..6])? else {
        return Err(Error::Invalid);
    };
    let expected = Profile::new(ProfileSpec {
        format: Format::Eht,
        feedback: Feedback::Mu,
        columns: 2,
        rows: 3,
        width_mhz: 80,
        grouping: 16,
        fine_codebook: true,
        coverage: Coverage::Eht(30),
        dialog: 17,
    })?;
    assert_eq!(control.profile(), expected);
    let g = Geometry::from_control(expected)?;
    assert_eq!(g.matrices(), 66);
    assert_eq!(g.snr_tones(), 66);
    assert_eq!(g.len(), 2 + 66 * 6 + 66);
    // Nonuniform 48-bit matrices: every angle slot, row, column and
    // matrix has distinguishable data, including across segment boundaries.
    let order = [
        (AngleKind::Phi, 1, 1, 9),
        (AngleKind::Phi, 2, 1, 9),
        (AngleKind::Psi, 2, 1, 7),
        (AngleKind::Psi, 3, 1, 7),
        (AngleKind::Phi, 2, 2, 9),
        (AngleKind::Psi, 3, 2, 7),
    ];
    let value = |matrix: usize, ordinal: usize, width: u32| -> Result<u16> {
        u16::try_from((matrix * 11 + ordinal * 37 + 3) & ((1 << width) - 1))
            .map_err(|_| Error::Invalid)
    };
    let mut payload = vec![0x7f, 0x80];
    for matrix in 0..66 {
        let mut word = 0_u64;
        let mut shift = 0;
        for (ordinal, (_, _, _, width)) in order.into_iter().enumerate() {
            word |= u64::from(value(matrix, ordinal, width)?) << shift;
            shift += width;
        }
        payload.extend(&word.to_le_bytes()[..6]);
    }
    for tone in 0_u8..66 {
        payload.push((tone & 15) | (((tone + 7) & 15) << 4));
    }
    assert_eq!(payload.len(), 464);
    let mut parts = [&[][..]; SEGMENTS];
    // Multiple boundaries within a matrix and at the exclusive SNR field.
    let boundaries = [0, 1, 3, 5, 23, 71, 2 + 66 * 6, 2 + 66 * 6 + 1, g.len()];
    for (index, window) in boundaries.windows(2).enumerate() {
        parts[index] = &payload[window[0]..window[1]];
    }
    let report = Report::new(g, parts)?;
    assert_eq!(report.average_snr_qdb(0), Some(215));
    assert_eq!(report.average_snr_qdb(1), Some(-40));
    for matrix in 0..66 {
        for (index, (kind, row, column, width)) in order.into_iter().enumerate() {
            assert_eq!(
                report.angle(matrix, index),
                Some(Angle {
                    kind,
                    row,
                    column,
                    value: value(matrix, index, width)?
                })
            );
        }
    }
    let signed = |n: u8| {
        i8::try_from(n & 15)
            .map(|v| if v >= 8 { v - 16 } else { v })
            .map_err(|_| Error::Invalid)
    };
    for tone in 0_u8..66 {
        assert_eq!(
            report.delta_snr_db(usize::from(tone), 0),
            Some(signed(tone)?)
        );
        assert_eq!(
            report.delta_snr_db(usize::from(tone), 1),
            Some(signed(tone + 7)?)
        );
    }
    assert_eq!(report.delta_snr_db(66, 0), None);
    assert_eq!(report.angle(66, 0), None);
    assert_eq!(report.angle(0, 6), None);
    Ok(())
}

#[test]
fn eight_segments_retransmission_and_incompatible_clocks() -> Result<()> {
    let mut owner = Owner::<Vec<u8>>::new(identity())?;
    let request = request(10)?;
    let ticket = owner.begin(request)?;
    let profile = request.geometry.profile();
    assert_eq!(owner.missing_segments(ticket)?, 255);
    let wrong = Stamp {
        clock: Clock {
            domain: nz(2),
            ..stamp(11).clock
        },
        ..stamp(11)
    };
    assert_eq!(
        owner.segment(ticket, Control::new(profile, 6, false)?, vec![6], wrong),
        Err((Error::Clock, vec![6]))
    );
    for remaining in [6, 0, 4, 2, 7, 1, 3, 5] {
        let bytes = if remaining == 7 {
            vec![7; 6]
        } else {
            vec![remaining]
        };
        owner
            .segment(
                ticket,
                Control::new(profile, remaining, remaining == 7)?,
                bytes,
                stamp(11),
            )
            .map_err(|(error, _)| error)?;
    }
    assert_eq!(owner.missing_segments(ticket)?, 0);
    // The DMA fence can arrive before command completion.
    owner.dma_retired(ticket)?;
    assert_eq!(owner.finish(ticket).err(), Some(Error::State));
    assert_eq!(
        owner.status(ticket, Status::Success, wrong),
        Err(Error::Clock)
    );
    owner.status(ticket, Status::Success, stamp(12))?;
    let completion = owner.finish(ticket)?;
    assert_eq!(completion.end(), End::Measured);
    assert_eq!(completion.report()?.average_snr_qdb(0), Some(95));
    assert_eq!(owner.finish(ticket).err(), Some(Error::Stale));
    Ok(())
}
