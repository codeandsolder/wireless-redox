// SPDX-License-Identifier: GPL-2.0-only
//! Independent spectrum, power and contention constraints.

use core::num::NonZeroU64;
use wireless_cfg80211::regulatory::{
    Admission, Authority, ChannelDef, Classes, DfsRegion, DfsRegions, DfsSlot, Edca, Environment,
    Error, GrantSlot, History, Limits, Operation, Phy, Policy, PowerClass, PowerEvidence,
    RadioChannel, RadioFeatures, Request, Resources, Restrictions, Rule, Source, Width, Wmm,
};
use wireless_ieee80211::channel::{Band, Channel};

const fn rule(start_khz: u32, end_khz: u32, max_bw_khz: u32) -> Rule {
    Rule {
        start_khz,
        end_khz,
        max_bw_khz,
        auto_bw: false,
        classes: Classes::one(PowerClass::Legacy),
        restrictions: Restrictions::NONE,
        limits: Limits {
            eirp_mbm: None,
            psd_mbm_mhz: None,
            antenna_gain_mbi: None,
            conducted_mbm: None,
        },
        cac_ms: 0,
        wmm: None,
    }
}

#[test]
fn automatic_bandwidth_is_bounded_by_connected_spectrum_and_selected_class() {
    let first = rule(5_150_000, 5_190_000, 40_000);
    let central = Rule {
        auto_bw: true,
        ..rule(5_190_000, 5_230_000, 20_000)
    };
    let third = rule(5_230_000, 5_310_000, 80_000);
    let fourth = rule(5_310_000, 5_470_000, 160_000);
    let unrelated = rule(5_471_000, 5_600_000, 80_000);
    let ordered = [first, central, third, fourth, unrelated];
    let shuffled = [unrelated, fourth, third, first, central];
    assert_eq!(
        Source::ordered(&ordered).effective_bandwidth(1, PowerClass::Legacy),
        Some(320_000)
    );
    assert_eq!(
        Source::constraints(&shuffled).effective_bandwidth(4, PowerClass::Legacy),
        Some(320_000)
    );
    assert_eq!(
        Source::ordered(&ordered).effective_bandwidth(0, PowerClass::Legacy),
        Some(40_000)
    );
    let wrong_class = Rule {
        classes: Classes::one(PowerClass::Lpi),
        ..third
    };
    let blocked = [first, central, wrong_class, fourth, unrelated];
    for source in [Source::ordered(&blocked), Source::constraints(&blocked)] {
        assert_eq!(
            source.effective_bandwidth(1, PowerClass::Legacy),
            Some(80_000)
        );
        assert_eq!(source.effective_bandwidth(1, PowerClass::Lpi), None);
        assert_eq!(source.effective_bandwidth(2, PowerClass::Legacy), None);
        assert_eq!(source.effective_bandwidth(5, PowerClass::Legacy), None);
    }
    let one_khz_gap = [
        first,
        central,
        Rule {
            start_khz: 5_230_001,
            max_bw_khz: 40_000,
            ..third
        },
        fourth,
    ];
    for source in [
        Source::ordered(&one_khz_gap),
        Source::constraints(&one_khz_gap),
    ] {
        assert_eq!(
            source.effective_bandwidth(1, PowerClass::Legacy),
            Some(80_000)
        );
    }
}

#[test]
fn automatic_bandwidth_cannot_override_explicit_prohibitions() {
    let base = Rule {
        auto_bw: true,
        ..rule(5_150_000, 5_470_000, 20_000)
    };
    for (flags, expected) in [
        (Restrictions::NONE, 320_000),
        (Restrictions::NO_320, 160_000),
        (Restrictions::NO_160, 80_000),
        (Restrictions::NO_80, 40_000),
        (Restrictions::NO_HT40_PLUS, 320_000),
        (Restrictions::NO_HT40_MINUS, 320_000),
        (
            Restrictions::NO_HT40_PLUS.union(Restrictions::NO_HT40_MINUS),
            20_000,
        ),
        (Restrictions::NO_320.union(Restrictions::NO_80), 40_000),
    ] {
        let domain = [Rule {
            restrictions: flags,
            ..base
        }];
        assert_eq!(
            Source::ordered(&domain).effective_bandwidth(0, PowerClass::Legacy),
            Some(expected)
        );
        assert_eq!(
            Source::constraints(&domain).effective_bandwidth(0, PowerClass::Legacy),
            Some(expected)
        );
    }
}

#[test]
fn intersections_resolve_each_original_domain_before_clipping_to_shared_spectrum()
-> Result<(), Error> {
    let a = [
        Rule {
            auto_bw: true,
            ..rule(5_150_000, 5_190_000, 20_000)
        },
        rule(5_190_000, 5_230_000, 40_000),
        rule(5_230_000, 5_310_000, 80_000),
    ];
    let b = [
        Rule {
            auto_bw: true,
            ..rule(5_160_000, 5_220_000, 20_000)
        },
        rule(5_220_000, 5_300_000, 80_000),
    ];
    let left = Source::ordered(&a);
    let right = Source::ordered(&b);
    // Both AUTO_BW inputs authorize their connected domain, but the overlap
    // of the selected spectral rules is exactly 30 MHz.
    let combined = left
        .intersect(0, right, 0, PowerClass::Legacy)
        .ok_or(Error::Policy)?;
    assert_eq!(
        combined,
        Rule {
            auto_bw: true,
            ..rule(5_160_000, 5_190_000, 30_000)
        }
    );
    assert_eq!(
        right.intersect(0, left, 0, PowerClass::Legacy),
        Some(combined)
    );
    let fixed = [rule(5_160_000, 5_220_000, 20_000)];
    assert_eq!(
        left.intersect(0, Source::ordered(&fixed), 0, PowerClass::Legacy),
        Some(rule(5_160_000, 5_190_000, 20_000))
    );
    assert_eq!(left.intersect(0, right, 1, PowerClass::Legacy), None);
    assert_eq!(left.intersect(0, right, 0, PowerClass::Vlp), None);
    assert_eq!(left.intersect(99, right, 0, PowerClass::Legacy), None);
    let invalid = [rule(5_160_000, 5_170_000, 20_000)];
    assert_eq!(
        Source::ordered(&invalid).effective_bandwidth(0, PowerClass::Legacy),
        None
    );
    assert_eq!(
        left.intersect(0, Source::ordered(&invalid), 0, PowerClass::Legacy),
        None
    );
    Ok(())
}

const fn edca(cw_min: u16, cw_max: u16, cot: u16, aifsn: u8) -> Edca {
    Edca {
        cw_min,
        cw_max,
        cot,
        aifsn,
    }
}

#[test]
fn rule_intersection_keeps_role_and_access_category_limits_independent() -> Result<(), Error> {
    let a = Rule {
        restrictions: Restrictions::DFS.union(Restrictions::NO_320),
        classes: Classes::one(PowerClass::Lpi).union(Classes::one(PowerClass::Vlp)),
        limits: Limits {
            eirp_mbm: Some(2300),
            psd_mbm_mhz: Some(500),
            antenna_gain_mbi: None,
            conducted_mbm: Some(1800),
        },
        cac_ms: 60_000,
        wmm: Some(Wmm {
            client: [
                edca(3, 7, 20, 2),
                edca(7, 31, 40, 2),
                edca(15, 63, 0, 3),
                edca(31, 127, 0, 7),
            ],
            ap: [
                edca(7, 15, 10, 3),
                edca(15, 63, 15, 4),
                edca(31, 127, 0, 5),
                edca(63, 255, 0, 9),
            ],
        }),
        ..rule(5_945_000, 6_265_000, 320_000)
    };
    let b = Rule {
        restrictions: Restrictions::NO_IR.union(Restrictions::NO_160),
        classes: Classes::one(PowerClass::Vlp).union(Classes::one(PowerClass::Standard)),
        limits: Limits {
            eirp_mbm: Some(2000),
            psd_mbm_mhz: Some(-100),
            antenna_gain_mbi: Some(400),
            conducted_mbm: None,
        },
        cac_ms: 120_000,
        wmm: Some(Wmm {
            client: [
                edca(7, 15, 12, 4),
                edca(3, 15, 30, 3),
                edca(31, 127, 8, 2),
                edca(15, 63, 4, 8),
            ],
            ap: [
                edca(3, 7, 6, 2),
                edca(31, 127, 20, 6),
                edca(15, 63, 12, 4),
                edca(127, 511, 16, 8),
            ],
        }),
        ..rule(6_105_000, 6_425_000, 160_000)
    };
    let expected = Rule {
        restrictions: Restrictions::DFS
            .union(Restrictions::NO_320)
            .union(Restrictions::NO_IR)
            .union(Restrictions::NO_160),
        classes: Classes::one(PowerClass::Vlp),
        limits: Limits {
            eirp_mbm: Some(2000),
            psd_mbm_mhz: Some(-100),
            antenna_gain_mbi: Some(400),
            conducted_mbm: Some(1800),
        },
        cac_ms: 120_000,
        wmm: Some(Wmm {
            client: [
                edca(7, 15, 12, 4),
                edca(7, 31, 30, 3),
                edca(31, 127, 0, 3),
                edca(31, 127, 0, 8),
            ],
            ap: [
                edca(7, 15, 6, 3),
                edca(31, 127, 15, 6),
                edca(31, 127, 0, 5),
                edca(127, 511, 0, 9),
            ],
        }),
        ..rule(6_105_000, 6_265_000, 160_000)
    };
    assert_eq!(a.intersection(b), Some(expected));
    assert_eq!(b.intersection(a), Some(expected));
    assert_eq!(
        a.intersection(Rule {
            classes: Classes::one(PowerClass::Standard),
            ..b
        }),
        None
    );
    assert_eq!(
        a.intersection(Rule {
            start_khz: 6_265_000,
            end_khz: 6_425_000,
            ..b
        }),
        None
    );
    assert_eq!(
        a.intersection(Rule { wmm: None, ..b })
            .ok_or(Error::Policy)?
            .wmm,
        a.wmm
    );
    assert_eq!(
        b.intersection(Rule { wmm: None, ..a })
            .ok_or(Error::Policy)?
            .wmm,
        b.wmm
    );
    let malformed = Rule {
        wmm: Some(Wmm {
            ap: [edca(4, 15, 0, 2); 4],
            client: [edca(3, 7, 0, 2); 4],
        }),
        ..b
    };
    assert!(!malformed.valid());
    assert_eq!(a.intersection(malformed), None);
    Ok(())
}

const fn radio(number: u16) -> RadioChannel {
    RadioChannel {
        channel: Channel {
            band: Band::Ghz5,
            number,
        },
        max_bw_khz: 160_000,
        ofdm_bw_khz: 160_000,
        he_bw_khz: 160_000,
        eht_bw_khz: 160_000,
        restrictions: Restrictions::NONE,
        features: RadioFeatures::NONCONTIGUOUS.union(RadioFeatures::PUNCTURING),
        radar_regions: DfsRegions::NONE,
    }
}

const fn policy<'a>(
    channels: &'a [RadioChannel],
    kernel: &'a [Rule],
    firmware: &'a [Rule],
    board: &'a [Rule],
) -> Policy<'a> {
    Policy {
        channels,
        kernel: Source::constraints(kernel),
        firmware: Source::constraints(firmware),
        board: Source::constraints(board),
        environment: Environment::Indoor,
        expires_ms: 900,
        dfs_region: DfsRegion::Etsi,
        nop_ms: 1_800_000,
        pre_cac_ms: 1000,
        afc: None,
    }
}

fn admit(policy: Policy<'_>, request: Request) -> Result<Admission, Error> {
    let history =
        History::fresh(NonZeroU64::MIN, 0, [DfsSlot::empty(); 8]).map_err(|(err, _)| err)?;
    let mut authority = Authority::start(
        Resources {
            history,
            policy,
            grants: [GrantSlot::empty(); 1],
            networks: [],
        },
        0,
    )
    .map_err(|(err, _)| err)?;
    let mut owner = authority.owner();
    let grant = owner.request(request, 1)?;
    owner.release_after_drain(grant.ticket, None, 2)?;
    Ok(grant.admission)
}

const POWER: PowerEvidence = PowerEvidence {
    eirp_gain: 400,
    antenna_gain: 300,
    spectral_spreading: 800,
};

#[test]
fn noncontiguous_transmission_requires_both_segments_but_not_unused_spectrum() -> Result<(), Error>
{
    let channels = [
        radio(36),
        radio(40),
        radio(44),
        radio(48),
        radio(100),
        radio(104),
        radio(108),
        radio(112),
    ];
    let primary = Channel {
        band: Band::Ghz5,
        number: 36,
    };
    let request = Request {
        channel: ChannelDef::new(primary, Width::Mhz80P80, 5_210_000, Some(5_530_000), 0)?,
        operation: Operation::Initiate(PowerClass::Legacy),
        phy: Phy::He,
        power: Some(POWER),
        expires_ms: 1000,
    };
    let ranges = [
        rule(5_170_000, 5_250_000, 80_000),
        rule(5_490_000, 5_570_000, 80_000),
    ];
    let kernel = [
        Rule {
            limits: Limits {
                eirp_mbm: Some(2500),
                ..Limits::default()
            },
            ..ranges[0]
        },
        Rule {
            limits: Limits {
                eirp_mbm: Some(1800),
                ..Limits::default()
            },
            ..ranges[1]
        },
    ];
    let firmware = [
        Rule {
            limits: Limits {
                psd_mbm_mhz: Some(1000),
                ..Limits::default()
            },
            ..ranges[0]
        },
        Rule {
            limits: Limits {
                psd_mbm_mhz: Some(900),
                ..Limits::default()
            },
            ..ranges[1]
        },
    ];
    let board = ranges.map(|r| Rule {
        limits: Limits {
            conducted_mbm: Some(1900),
            antenna_gain_mbi: Some(300),
            ..Limits::default()
        },
        ..r
    });
    let qualified = policy(&channels, &kernel, &firmware, &board);
    let grant = admit(qualified, request)?;
    assert_eq!(grant.expires_ms, 900);
    assert_eq!(
        grant.limits,
        Limits {
            eirp_mbm: Some(1800),
            psd_mbm_mhz: Some(900),
            antenna_gain_mbi: Some(300),
            conducted_mbm: Some(1900),
        }
    );
    // 18 dBm EIRP minus 4 dB gain allows 14 dBm. The density
    // constraint is tighter: 9 dBm/MHz + 8 dB spreading - 4 dB gain.
    assert_eq!(grant.conducted_mbm, Some(1300));
    assert_eq!(
        admit(policy(&channels, &kernel[..1], &firmware, &board), request),
        Err(Error::Prohibited)
    );
    assert_eq!(
        admit(policy(&channels, &kernel, &firmware[..1], &board), request),
        Err(Error::Prohibited)
    );
    assert_eq!(
        admit(policy(&channels, &kernel, &firmware, &board[..1]), request),
        Err(Error::Prohibited)
    );
    assert_eq!(
        admit(policy(&channels[..7], &kernel, &firmware, &board), request),
        Err(Error::Prohibited)
    );
    let mut incapable = channels;
    incapable[7].features = RadioFeatures::NONE;
    assert_eq!(
        admit(policy(&incapable, &kernel, &firmware, &board), request),
        Err(Error::Prohibited)
    );
    Ok(())
}

#[test]
fn transmit_power_requires_actual_board_and_waveform_evidence() -> Result<(), Error> {
    let channels = [radio(36)];
    let base = rule(5_170_000, 5_190_000, 20_000);
    let kernel = [Rule {
        limits: Limits {
            eirp_mbm: Some(2100),
            ..Limits::default()
        },
        ..base
    }];
    let firmware = [Rule {
        limits: Limits {
            psd_mbm_mhz: Some(800),
            ..Limits::default()
        },
        ..base
    }];
    let board = [Rule {
        limits: Limits {
            conducted_mbm: Some(1200),
            antenna_gain_mbi: Some(300),
            ..Limits::default()
        },
        ..base
    }];
    let qualified = policy(&channels, &kernel, &firmware, &board);
    let request = Request {
        channel: ChannelDef::new(channels[0].channel, Width::Mhz20, 5_180_000, None, 0)?,
        operation: Operation::Initiate(PowerClass::Legacy),
        phy: Phy::He,
        power: Some(POWER),
        expires_ms: 900,
    };
    // Board 12 dBm is the ceiling even when both radiated constraints permit more.
    assert_eq!(admit(qualified, request)?.conducted_mbm, Some(1200));
    let no_spread = Request {
        power: Some(PowerEvidence {
            spectral_spreading: 0,
            ..POWER
        }),
        ..request
    };
    assert_eq!(admit(qualified, no_spread)?.conducted_mbm, Some(400));
    for power in [
        None,
        Some(PowerEvidence {
            antenna_gain: 301,
            ..POWER
        }),
        Some(PowerEvidence {
            spectral_spreading: -1,
            ..POWER
        }),
    ] {
        assert_eq!(
            admit(qualified, Request { power, ..request }),
            Err(Error::Evidence)
        );
    }
    assert_eq!(
        admit(policy(&channels, &kernel, &firmware, &[base]), request),
        Err(Error::Evidence)
    );
    assert_eq!(
        admit(policy(&channels, &[base], &[base], &board), request),
        Err(Error::Evidence)
    );
    let listen = Request {
        operation: Operation::Listen(PowerClass::Legacy),
        power: None,
        ..request
    };
    assert_eq!(admit(qualified, listen)?.conducted_mbm, None);
    let passive = [Rule {
        restrictions: Restrictions::NO_IR,
        ..kernel[0]
    }];
    let p = policy(&channels, &passive, &firmware, &board);
    assert_eq!(admit(p, request), Err(Error::Prohibited));
    assert_eq!(admit(p, listen)?.conducted_mbm, None);
    Ok(())
}
