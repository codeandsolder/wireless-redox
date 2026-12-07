// SPDX-License-Identifier: GPL-2.0-only
//! Common-window occupancy and real RF authority qualification.

use super::*;
use core::num::NonZeroU32;
use wireless_cfg80211::{
    interference_policy::{
        self as ip, Bounds, Candidate, Control, Current, Decision, Keep, Observation, Pattern,
        Samples, Snapshot,
    },
    regulatory::{Grant, Owner},
};
use wireless_mac80211::telemetry::{Clock, Scope, Stamp};

type Test<T = ()> = Result<T, String>;

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}

const SCOPE: Scope = Scope {
    device: NonZeroU64::MIN,
    radio: NonZeroU64::MIN,
    interface: None,
    link: None,
    peer: None,
};

const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: NonZeroU64::MIN,
            hz: nz64(1000),
        },
        ticks,
    }
}

const POLICY: ip::Policy = ip::Policy {
    max_age_ns: nz64(100_000_000),
    min_window_ns: nz64(50_000_000),
    min_dwell_ns: 500_000_000,
    horizon_ms: units(1000),
    hysteresis: 1000,
};

const fn nz64(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}

const fn units(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(n) => n,
        None => NonZeroU32::MIN,
    }
}

const fn pattern(clear: u16, count: u32) -> Pattern {
    Pattern {
        clear,
        units: units(count),
    }
}

fn six(width: Width, punctured: u16) -> Test<ChannelDef> {
    check(ChannelDef::new(
        ch(Band::Ghz6, 1),
        width,
        5_945_000 + width.segment_khz() / 2,
        None,
        punctured,
    ))
}

fn five(width: Width, punctured: u16) -> Test<ChannelDef> {
    check(ChannelDef::new(
        ch(Band::Ghz5, 36),
        width,
        5_170_000 + width.segment_khz() / 2,
        None,
        punctured,
    ))
}

const fn candidate(channel: ChannelDef, fallbacks: &[ChannelDef], ms: u32) -> Candidate<'_> {
    Candidate {
        request: tx(channel, Operation::Initiate(PowerClass::Lpi), DAY),
        fallbacks,
        transition_ms: units(ms),
    }
}

const fn snapshot<'a>(
    grant: &Grant,
    survey: ChannelDef,
    samples: Samples<'a>,
    fallbacks: &'a [ChannelDef],
    candidates: &'a [Candidate<'a>],
) -> Snapshot<'a> {
    Snapshot {
        scope: SCOPE,
        now: stamp(1000),
        rf_now_ms: 1000,
        current: Current {
            ticket: grant.ticket,
            since: stamp(0),
            fallbacks,
            control: Control::Host,
        },
        observation: Some(Observation {
            scope: SCOPE,
            context: grant.context,
            survey,
            start: stamp(900),
            end: stamp(990),
            total: units(100),
            samples,
        }),
        candidates,
    }
}

fn with_six(
    current: ChannelDef,
    test: impl FnOnce(&mut Owner<'_, Policy<'_>>, Grant) -> Test,
) -> Test {
    let channels = core::array::from_fn::<_, 16, _>(|i| {
        entry(ch(Band::Ghz6, 1 + 4 * u16::try_from(i).unwrap_or_default()))
    });
    let rules = [rule(5_945_000, 6_265_000, 320_000)];
    let mut authority = check(authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 16],
        [GrantSlot::empty(); 2],
        [],
    ))?;
    let mut owner = authority.owner();
    let grant = check(owner.request(tx(current, Operation::Initiate(PowerClass::Lpi), DAY), 0))?;
    test(&mut owner, grant)
}

#[test]
fn partial_interference_prefers_puncturing_without_losing_primary() -> Test {
    let wide = six(Width::Mhz80, 0)?;
    let punctured = six(Width::Mhz80, 8)?;
    let narrow = six(Width::Mhz40, 0)?;
    let fallbacks = [narrow];
    with_six(wide, |owner, grant| {
        let patterns = [pattern(7, 90), pattern(15, 10)];
        let candidates = [
            candidate(narrow, &[], 10),
            candidate(punctured, &fallbacks, 10),
        ];
        let snap = snapshot(
            &grant,
            wide,
            Samples::Joint {
                observed: 15,
                patterns: &patterns,
            },
            &fallbacks,
            &candidates,
        );
        let Decision::Recommend(choice) = check(POLICY.choose(owner, &snap))? else {
            return Err("no improvement".into());
        };
        assert_eq!(choice.request.channel, punctured);
        assert_eq!(
            choice.baseline,
            Bounds {
                lower: 44_000,
                upper: 44_000
            }
        );
        assert_eq!(
            choice.opportunity,
            Bounds {
                lower: 60_000,
                upper: 60_000
            }
        );
        assert_eq!(choice.discounted.lower, 59_400);
        assert_eq!(choice.current, grant.context);
        // No hypothetical grants were allocated; the actual current grant
        // is live and a real transition still requires the regular fence.
        assert_eq!(check(owner.validate(grant.ticket, true, 1000))?, &grant);
        // The only free grant slot must still be available after choosing.
        // Cancellation must return that capacity without invalidating the
        // live context, irrespective of how identifiers are allocated.
        for now in [1000, 1001] {
            let (id, prospective) = check(owner.begin_retune(choice.request, now))?;
            assert_ne!(prospective.context, grant.context);
            assert_eq!(check(owner.validate(grant.ticket, true, now))?, &grant);
            assert_eq!(
                owner.validate(prospective.ticket, true, now),
                Err(Error::Stale)
            );
            assert_eq!(
                owner.validate(prospective.ticket, false, now),
                Err(Error::Stale)
            );
            check(owner.cancel_retune(id, now))?;
            assert_eq!(
                owner.validate(prospective.ticket, false, now),
                Err(Error::Stale)
            );
            assert_eq!(check(owner.validate(grant.ticket, true, now))?, &grant);
        }
        Ok(())
    })
}

#[test]
fn clear_restoration_requires_all_subchannels_and_actual_dwell() -> Test {
    let wide = six(Width::Mhz80, 0)?;
    let punctured = six(Width::Mhz80, 8)?;
    with_six(punctured, |owner, grant| {
        let candidates = [candidate(wide, &[], 10)];
        let incomplete = [Some(100), Some(100), Some(100), None];
        let snap = snapshot(
            &grant,
            wide,
            Samples::Marginal(&incomplete),
            &[],
            &candidates,
        );
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::NoImprovement)
        );
        let complete = [Some(100); 4];
        let mut snap = snapshot(&grant, wide, Samples::Marginal(&complete), &[], &candidates);
        snap.current.since = stamp(800);
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::Dwell)
        );
        snap.current.since = stamp(950);
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::Unmeasured)
        );
        snap.current.since = stamp(0);
        let Decision::Recommend(choice) = check(POLICY.choose(owner, &snap))? else {
            return Err("restoration".into());
        };
        assert_eq!(choice.request.channel, wide);
        assert_eq!(choice.opportunity.lower, 80_000);
        snap.current.control = Control::Device;
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Observe(choice)
        );
        Ok(())
    })
}

#[test]
fn correlated_clear_time_and_dynamic_bandwidth_avoid_unnecessary_changes() -> Test {
    let wide = six(Width::Mhz80, 0)?;
    let narrow = six(Width::Mhz40, 0)?;
    let fallbacks = [narrow];
    with_six(wide, |owner, grant| {
        let candidates = [candidate(narrow, &[], 10)];
        let marginals = [Some(50); 4];
        let snap = snapshot(
            &grant,
            wide,
            Samples::Marginal(&marginals),
            &fallbacks,
            &candidates,
        );
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::NoImprovement)
        );
        let correlated = [pattern(0, 50), pattern(15, 50)];
        let snap = snapshot(
            &grant,
            wide,
            Samples::Joint {
                observed: 15,
                patterns: &correlated,
            },
            &fallbacks,
            &candidates,
        );
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::NoImprovement)
        );
        let clear_primary_half = [pattern(3, 100)];
        let snap = snapshot(
            &grant,
            wide,
            Samples::Joint {
                observed: 15,
                patterns: &clear_primary_half,
            },
            &fallbacks,
            &candidates,
        );
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::NoImprovement)
        );
        let snap = snapshot(
            &grant,
            wide,
            Samples::Joint {
                observed: 15,
                patterns: &clear_primary_half,
            },
            &[],
            &candidates,
        );
        assert!(matches!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Recommend(_)
        ));
        // A busy primary cannot be substituted by free secondary spectrum.
        let busy_primary = [pattern(14, 100)];
        let snap = snapshot(
            &grant,
            wide,
            Samples::Joint {
                observed: 15,
                patterns: &busy_primary,
            },
            &[],
            &candidates,
        );
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::NoImprovement)
        );
        Ok(())
    })
}

#[test]
fn stale_invalid_and_foreign_measurements_cannot_recommend() -> Test {
    let narrow = six(Width::Mhz40, 0)?;
    let wide = six(Width::Mhz80, 0)?;
    with_six(narrow, |owner, grant| {
        let candidates = [candidate(wide, &[], 10)];
        let complete = [Some(100); 4];
        let mut snap = snapshot(&grant, wide, Samples::Marginal(&complete), &[], &candidates);
        let original = snap.observation.ok_or("observation")?;
        let expected = check(POLICY.choose(owner, &snap))?;
        assert!(matches!(expected, Decision::Recommend(choice) if choice.request.channel == wide));
        snap.observation = Some(Observation {
            end: stamp(899),
            start: stamp(800),
            ..original
        });
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::Unmeasured)
        );
        snap.observation = Some(Observation {
            start: stamp(980),
            ..original
        });
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::Unmeasured)
        );
        snap.observation = Some(Observation {
            end: stamp(1001),
            ..original
        });
        assert_eq!(POLICY.choose(owner, &snap), Err(ip::Error::Stale));
        snap.observation = Some(Observation {
            scope: Scope {
                device: NonZeroU64::new(2).ok_or("device")?,
                ..SCOPE
            },
            ..original
        });
        assert_eq!(POLICY.choose(owner, &snap), Err(ip::Error::Stale));
        let bad = [pattern(15, 101)];
        snap.observation = Some(Observation {
            samples: Samples::Joint {
                observed: 15,
                patterns: &bad,
            },
            ..original
        });
        assert_eq!(POLICY.choose(owner, &snap), Err(ip::Error::Invalid));
        let duplicate = [pattern(15, 50), pattern(15, 50)];
        snap.observation = Some(Observation {
            samples: Samples::Joint {
                observed: 15,
                patterns: &duplicate,
            },
            ..original
        });
        assert_eq!(POLICY.choose(owner, &snap), Err(ip::Error::Invalid));
        let outside = [pattern(16, 100)];
        snap.observation = Some(Observation {
            samples: Samples::Joint {
                observed: 15,
                patterns: &outside,
            },
            ..original
        });
        assert_eq!(POLICY.choose(owner, &snap), Err(ip::Error::Invalid));
        snap.observation = None;
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::Unmeasured)
        );
        snap.observation = Some(original);
        assert_eq!(check(POLICY.choose(owner, &snap))?, expected);
        assert_eq!(check(owner.validate(grant.ticket, true, 1000))?, &grant);
        Ok(())
    })
}

#[test]
fn transition_cost_and_hysteresis_are_independent() -> Test {
    let narrow = six(Width::Mhz40, 0)?;
    let wide = six(Width::Mhz80, 0)?;
    with_six(narrow, |owner, grant| {
        let complete = [Some(100); 4];
        let expensive = [candidate(wide, &[], 600)];
        let snap = snapshot(&grant, wide, Samples::Marginal(&complete), &[], &expensive);
        assert_eq!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Keep(Keep::NoImprovement)
        );
        let cheap = [candidate(wide, &[], 100)];
        let snap = snapshot(&grant, wide, Samples::Marginal(&complete), &[], &cheap);
        assert_eq!(
            check(
                ip::Policy {
                    hysteresis: 32_000,
                    ..POLICY
                }
                .choose(owner, &snap)
            )?,
            Decision::Keep(Keep::NoImprovement)
        );
        assert!(matches!(
            check(POLICY.choose(owner, &snap))?,
            Decision::Recommend(_)
        ));
        Ok(())
    })
}

#[test]
fn dfs_filters_candidates_without_allocating() -> Test {
    let current = five(Width::Mhz80, 0)?;
    let wide = five(Width::Mhz160, 0)?;
    let channels = core::array::from_fn::<_, 8, _>(|i| {
        entry(ch(
            Band::Ghz5,
            36 + 4 * u16::try_from(i).unwrap_or_default(),
        ))
    });
    let rules = [
        rule(5_170_000, 5_330_000, 160_000),
        dfs_rule(5_250_000, 5_330_000, 160_000),
    ];
    // Use adjacent rules; each includes the actual 160 MHz nominal limit.
    // raw rules must have extent >= max width, so widen DFS extent above.
    let rules = [
        rules[0],
        Rule {
            end_khz: 5_410_000,
            ..rules[1]
        },
    ];
    let mut authority = check(authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 8],
        [GrantSlot::empty(); 2],
        [],
    ))?;
    let mut owner = authority.owner();
    let grant = check(owner.request(tx(current, Operation::Initiate(PowerClass::Legacy), DAY), 0))?;
    let request = tx(wide, Operation::Initiate(PowerClass::Legacy), DAY);
    assert_eq!(owner.preview_retune(request, 1000), Err(Error::Dfs));
    let candidates = [Candidate {
        request,
        fallbacks: &[],
        transition_ms: units(10),
    }];
    let complete = [Some(100); 8];
    let snap = snapshot(&grant, wide, Samples::Marginal(&complete), &[], &candidates);
    assert_eq!(
        check(POLICY.choose(&mut owner, &snap))?,
        Decision::Keep(Keep::NoImprovement)
    );
    assert_eq!(check(owner.validate(grant.ticket, true, 1000))?, &grant);
    Ok(())
}

#[test]
fn high_primary_puncturing_uses_absolute_centers() -> Test {
    let primary = ch(Band::Ghz6, 13);
    let wide = check(ChannelDef::new(primary, Width::Mhz80, 5_985_000, None, 0))?;
    let punctured = check(ChannelDef::new(primary, Width::Mhz80, 5_985_000, None, 1))?;
    assert_eq!(punctured.nominal_subchannels().count(), 4);
    assert_eq!(punctured.subchannels().count(), 3);
    with_six(wide, |owner, grant| {
        let candidates = [candidate(punctured, &[], 10)];
        let clear = [Some(0), Some(100), Some(100), Some(100)];
        let snap = snapshot(&grant, wide, Samples::Marginal(&clear), &[], &candidates);
        let Decision::Recommend(choice) = check(POLICY.choose(owner, &snap))? else {
            return Err("high primary".into());
        };
        assert_eq!(choice.opportunity.lower, 60_000);
        Ok(())
    })
}

#[test]
fn split_and_320_mhz_geometry_use_original_frequency_coordinates() -> Test {
    let primary = ch(Band::Ghz6, 33);
    // Primary segment is the higher-frequency segment. The observation
    // order must stay primary-segment first rather than sorted frequency.
    let split = check(ChannelDef::new(
        primary,
        Width::Mhz80P80,
        6_145_000,
        Some(5_985_000),
        0,
    ))?;
    let current = check(ChannelDef::new(primary, Width::Mhz80, 6_145_000, None, 0))?;
    let wide = check(ChannelDef::new(primary, Width::Mhz320, 6_105_000, None, 0))?;
    let punctured = check(ChannelDef::new(
        primary,
        Width::Mhz320,
        6_105_000,
        None,
        0xf0,
    ))?;
    with_six(current, |owner, grant| {
        let candidates = [candidate(split, &[], 10)];
        let pattern = [pattern(0xff, 100)];
        let snap = snapshot(
            &grant,
            split,
            Samples::Joint {
                observed: 0xff,
                patterns: &pattern,
            },
            &[],
            &candidates,
        );
        let Decision::Recommend(choice) = check(POLICY.choose(owner, &snap))? else {
            return Err("split restore".into());
        };
        assert_eq!(choice.opportunity.lower, 160_000);
        assert_eq!(choice.baseline.lower, 80_000);
        let clear =
            core::array::from_fn::<_, 16, _>(|i| Some(if (4..8).contains(&i) { 0 } else { 100 }));
        let candidates = [candidate(wide, &[], 10), candidate(punctured, &[], 10)];
        let snap = snapshot(&grant, wide, Samples::Marginal(&clear), &[], &candidates);
        let Decision::Recommend(choice) = check(POLICY.choose(owner, &snap))? else {
            return Err("320 MHz puncturing".into());
        };
        assert_eq!(choice.request.channel, punctured);
        assert_eq!(choice.opportunity.lower, 240_000);
        Ok(())
    })
}

#[test]
fn unsupported_puncturing_is_rejected_by_live_radio_authority() -> Test {
    let wide = six(Width::Mhz80, 0)?;
    let punctured = six(Width::Mhz80, 8)?;
    let channels = core::array::from_fn::<_, 4, _>(|i| RadioChannel {
        features: RadioFeatures::NONE,
        ..entry(ch(Band::Ghz6, 1 + 4 * u16::try_from(i).unwrap_or_default()))
    });
    let rules = [rule(5_945_000, 6_025_000, 80_000)];
    let mut authority = check(authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 4],
        [GrantSlot::empty(); 2],
        [],
    ))?;
    let mut owner = authority.owner();
    let grant = check(owner.request(tx(wide, Operation::Initiate(PowerClass::Lpi), DAY), 0))?;
    let candidates = [candidate(punctured, &[], 10)];
    let clear = [Some(100), Some(100), Some(100), Some(0)];
    let snap = snapshot(&grant, wide, Samples::Marginal(&clear), &[], &candidates);
    assert_eq!(
        check(POLICY.choose(&mut owner, &snap))?,
        Decision::Keep(Keep::NoImprovement)
    );
    assert_eq!(
        owner.preview_retune(candidates[0].request, 1000),
        Err(Error::Prohibited)
    );
    Ok(())
}

#[test]
fn client_requires_current_network_evidence_for_exact_candidate_geometry() -> Test {
    let narrow = six(Width::Mhz40, 0)?;
    let wide = six(Width::Mhz80, 0)?;
    let channels = core::array::from_fn::<_, 4, _>(|i| {
        entry(ch(Band::Ghz6, 1 + 4 * u16::try_from(i).unwrap_or_default()))
    });
    let rules = [rule(5_945_000, 6_025_000, 80_000)];
    let mut authority = check(authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 4],
        [GrantSlot::empty(); 2],
        [NetworkSlot::empty(); 4],
    ))?;
    let mut owner = authority.owner();
    let original = NetworkEvidence {
        bssid: [2, 0, 0, 0, 0, 1],
        class: PowerClass::Lpi,
        channel: narrow,
        limits: rules[0].limits,
        expires_ms: DAY,
    };
    let initial = check(owner.authorize_network(original, 0))?;
    let grant = check(owner.request(tx(narrow, Operation::Client(initial), DAY), 0))?;
    let wrong = check(owner.authorize_network(
        NetworkEvidence {
            bssid: [2, 0, 0, 0, 0, 2],
            channel: wide,
            ..original
        },
        1,
    ))?;
    let correct = check(owner.authorize_network(
        NetworkEvidence {
            channel: wide,
            ..original
        },
        1,
    ))?;
    let candidate = |op| Candidate {
        request: tx(wide, op, DAY),
        fallbacks: &[],
        transition_ms: units(10),
    };
    let clear = [Some(100); 4];
    let candidates = [
        candidate(Operation::Initiate(PowerClass::Lpi)),
        candidate(Operation::Client(wrong)),
        candidate(Operation::Client(initial)),
    ];
    let snap = snapshot(&grant, wide, Samples::Marginal(&clear), &[], &candidates);
    assert_eq!(
        check(POLICY.choose(&mut owner, &snap))?,
        Decision::Keep(Keep::NoImprovement)
    );
    let candidates = [candidate(Operation::Client(correct))];
    let snap = snapshot(&grant, wide, Samples::Marginal(&clear), &[], &candidates);
    assert!(matches!(
        check(POLICY.choose(&mut owner, &snap))?,
        Decision::Recommend(_)
    ));
    check(owner.withdraw_network(correct, 1000))?;
    assert_eq!(
        check(POLICY.choose(&mut owner, &snap))?,
        Decision::Keep(Keep::NoImprovement)
    );
    check(owner.withdraw_network(initial, 1000))?;
    assert_eq!(
        POLICY.choose(&mut owner, &snap),
        Err(ip::Error::Authority(Error::Stale))
    );
    Ok(())
}
