// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use core::{
    fmt::Debug,
    num::{NonZeroU8, NonZeroU32},
};
use wireless_cfg80211::{
    regulatory::{Grant, Owner},
    spatial_reuse as sr,
};
use wireless_mac80211::telemetry::{Clock, Scope, Stamp};

type Test<T = ()> = Result<T, String>;
fn checked<T, E: Debug>(r: Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
fn nz(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap_or(NonZeroU64::MIN)
}
fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: nz(1),
            hz: nz(1000),
        },
        ticks,
    }
}
fn offset(value: u8) -> Test<sr::Offset> {
    checked(sr::Offset::new(value))
}
fn with_grant(run: impl FnOnce(&mut Owner<'_, Policy<'_>>, Grant) -> Test) -> Test {
    let channels = [entry(ch(Band::Ghz5, 36))];
    let rules = [rule(5_170_000, 5_190_000, 20_000)];
    let mut rf = checked(authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 1],
        [GrantSlot::empty(); 2],
        [NetworkSlot::empty(); 1],
    ))?;
    let mut owner = rf.owner();
    let grant = checked(owner.request(
        tx(
            checked(def(Band::Ghz5, 36))?,
            Operation::Initiate(PowerClass::Legacy),
            DAY,
        ),
        0,
    ))?;
    run(&mut owner, grant)
}
fn advertisement(grant: &Grant, time: u64) -> Test<sr::Advertisement> {
    Ok(sr::Advertisement {
        identity: sr::Identity {
            scope: Scope {
                device: nz(1),
                radio: grant.context.id.radio(),
                interface: Some(nz(2)),
                link: Some(nz(3)),
                peer: None,
            },
            ticket: grant.ticket,
            context: grant.context,
            policy: nz(4),
            capability: nz(5),
        },
        origin: sr::Origin::LocalAp,
        seen: stamp(time),
        parameters: Some(checked(sr::Parameters::new(
            sr::Control::from_wire(12),
            Some(20),
            Some(sr::Srg {
                min_offset: 5,
                max_offset: 20,
                colors: 1 << 3,
                partial_bssids: 1 << 63,
            }),
        ))?),
    })
}
fn hardware() -> sr::Hardware {
    sr::Hardware {
        revision: nz(5),
        non_srg: sr::Thresholds::ALL,
        srg: sr::Thresholds::ALL,
        reference: sr::ReferencePower::Dbm21,
        connector_gain_mbi: 200,
        min_programmed_mbm: -1000,
    }
}
fn budget(
    owner: &mut Owner<'_, Policy<'_>>,
    ad: sr::Advertisement,
    hw: sr::Hardware,
    now: u64,
) -> Result<sr::Budget, sr::Error> {
    sr::Budget::new(owner, ad.identity, ad, hw, stamp(now), now, nz(500_000_000))
}
#[test]
fn power_coupling_and_classification() -> Test {
    with_grant(|owner, grant| {
        let ad = advertisement(&grant, 990)?;
        let b = checked(budget(owner, ad, hardware(), 1000))?;
        let setting = sr::Setting {
            non_srg: Some(offset(10)?),
            srg: Some(offset(10)?),
        };
        let plan = checked(b.plan(setting))?;
        assert_eq!(
            (
                plan.ordinary_mbm,
                plan.non_srg_mbm,
                plan.srg_mbm,
                plan.common_mbm
            ),
            (2300, Some(900), Some(1400), 900)
        );
        assert_eq!(
            checked(b.plan(sr::Setting {
                non_srg: None,
                srg: Some(offset(5)?)
            }))?
            .common_mbm,
            2300
        );
        assert_eq!(
            checked(b.plan(sr::Setting {
                non_srg: Some(offset(20)?),
                srg: None
            }))?
            .common_mbm,
            -100
        );
        for bss in [
            sr::Bss::Own,
            sr::Bss::Unknown,
            sr::Bss::Foreign { membership: None },
        ] {
            assert_eq!(b.opportunity(setting, bss, -9000), Ok(None));
        }
        let foreign = sr::Bss::Foreign {
            membership: Some(sr::Membership::PartialBssid(0)),
        };
        assert_eq!(b.opportunity(setting, foreign, -7200), Ok(None));
        assert_eq!(
            checked(b.opportunity(setting, foreign, -7201))?
                .ok_or("no opportunity")?
                .cap_mbm,
            900
        );
        let member = sr::Bss::Foreign {
            membership: Some(sr::Membership::PartialBssid(63)),
        };
        assert_eq!(
            checked(b.opportunity(setting, member, -7201))?
                .ok_or("no opportunity")?
                .cap_mbm,
            1400
        );
        assert_eq!(
            b.classify(sr::Bss::Foreign {
                membership: Some(sr::Membership::PartialBssid(64))
            }),
            Err(sr::Error::Invalid)
        );
        Ok(())
    })
}

#[test]
fn hardware_mask_power_and_expired_policy() -> Test {
    with_grant(|owner, grant| {
        let ad = advertisement(&grant, 990)?;
        let setting = sr::Setting {
            non_srg: Some(offset(10)?),
            srg: Some(offset(10)?),
        };
        let b = checked(budget(
            owner,
            ad,
            sr::Hardware {
                non_srg: checked(sr::Thresholds::from_bits(1 << 2))?,
                min_programmed_mbm: 1000,
                ..hardware()
            },
            1001,
        ))?;
        assert_eq!(b.plan(setting), Err(sr::Error::Unsupported));
        assert!(
            b.plan(sr::Setting {
                non_srg: Some(offset(2)?),
                srg: None
            })
            .is_ok()
        );
        assert_eq!(
            b.plan(sr::Setting {
                non_srg: None,
                srg: Some(offset(20)?)
            }),
            Err(sr::Error::Power)
        );
        let b = checked(budget(
            owner,
            sr::Advertisement {
                parameters: None,
                ..ad
            },
            hardware(),
            1002,
        ))?;
        assert_eq!(
            b.classify(sr::Bss::Foreign { membership: None }),
            Ok(Some(sr::Group::NonSrg))
        );
        assert_eq!(b.plan(setting), Err(sr::Error::Unsupported));
        assert_eq!(budget(owner, ad, hardware(), 1600), Err(sr::Error::Stale));
        checked(owner.revoke(grant.ticket, 1601))?;
        assert!(matches!(
            budget(owner, ad, hardware(), 1602),
            Err(sr::Error::Authority(_))
        ));
        Ok(())
    })
}
fn feedback() -> Test<sr::Feedback> {
    Ok(sr::Feedback {
        max_age_ns: nz(100_000_000),
        min_window_ns: nz(50_000_000),
        dwell_ns: 500_000_000,
        rollback_cooldown_ns: 500_000_000,
        baseline_age_ns: nz(100_000_000),
        min_attempts: NonZeroU32::new(10).ok_or("attempts")?,
        step_db: NonZeroU8::new(2).ok_or("step")?,
        max_initial_offset: offset(6)?,
        min_own_permille: 100,
        min_foreign_permille: 200,
        retry_limit_permille: 100,
        fairness_floor_permille: 700,
        occupancy_drift_permille: 100,
        improvement_permille: 100,
    })
}
fn baseline(identity: sr::Identity) -> Test<sr::Measurement> {
    let applied = sr::Applied {
        identity,
        generation: nz(1),
        setting: sr::Setting::OFF,
        power: sr::AppliedPower::Common(2300),
        since: stamp(0),
        owner: sr::TransitionOwner::Host,
    };
    Ok(sr::Measurement {
        applied,
        start: stamp(900),
        end: stamp(990),
        total: NonZeroU32::new(1000).ok_or("total")?,
        own: 700,
        non_srg: 600,
        srg: 400,
        attempts: 100,
        retries: 5,
        goodput_kbps: 10000,
        fairness_permille: 800,
        service_met: true,
        classified: true,
        comparable: true,
    })
}

#[test]
fn bounded_trials_overlap_rollback_and_stale_evidence() -> Test {
    with_grant(|owner, grant| {
        let ad = advertisement(&grant, 990)?;
        let b = checked(budget(owner, ad, hardware(), 1000))?;
        let baseline = baseline(ad.identity)?;
        let applied = baseline.applied;
        let policy = feedback()?;
        let snapshot = sr::Snapshot {
            now: stamp(1000),
            applied,
            measurement: Some(&baseline),
            trial: None,
            last_rollback: None,
        };
        let sr::Advice::Recommend {
            plan,
            change:
                sr::Change::Explore {
                    group,
                    baseline: original,
                },
        } = checked(policy.advise(b, snapshot))?
        else {
            return Err("expected exploration".into());
        };
        assert_eq!(*original, baseline);
        assert_eq!(group, sr::Group::NonSrg);
        assert_eq!(plan.setting.non_srg, Some(offset(1)?));
        assert_eq!(
            policy.advise(
                b,
                sr::Snapshot {
                    last_rollback: Some(stamp(900)),
                    ..snapshot
                }
            ),
            Ok(sr::Advice::Keep(sr::Keep::Dwell))
        );
        Ok(())
    })
}

fn trial(
    baseline: &sr::Measurement,
    plan: sr::Plan,
    group: sr::Group,
) -> (sr::Measurement, sr::Trial) {
    let applied = baseline.applied;
    let new = sr::Applied {
        generation: nz(2),
        setting: plan.setting,
        power: sr::AppliedPower::Common(plan.common_mbm),
        since: stamp(1000),
        ..applied
    };
    let current = sr::Measurement {
        applied: new,
        start: stamp(1000),
        end: stamp(1090),
        goodput_kbps: 12000,
        ..*baseline
    };
    let trial = sr::Trial {
        baseline: *baseline,
        experimental: new.generation,
        group,
    };
    (current, trial)
}

#[test]
fn feedback_accepts_only_matched_improvement() -> Test {
    with_grant(|owner, grant| {
        let ad = advertisement(&grant, 990)?;
        let baseline = baseline(ad.identity)?;
        let policy = feedback()?;
        let initial = checked(budget(owner, ad, hardware(), 1000))?;
        let plan = checked(initial.plan(sr::Setting {
            non_srg: Some(offset(1)?),
            srg: None,
        }))?;
        let (current, trial) = trial(&baseline, plan, sr::Group::NonSrg);
        let next = sr::Snapshot {
            now: stamp(1100),
            applied: current.applied,
            measurement: Some(&current),
            trial: Some(&trial),
            last_rollback: None,
        };
        let b = checked(budget(owner, ad, hardware(), 1100))?;
        assert_eq!(
            policy.advise(b, next),
            Ok(sr::Advice::Keep(sr::Keep::Accepted))
        );
        for measurement in [
            sr::Measurement {
                goodput_kbps: 10000,
                ..current
            },
            sr::Measurement {
                fairness_permille: 600,
                ..current
            },
            sr::Measurement {
                retries: 20,
                ..current
            },
            sr::Measurement {
                non_srg: 200,
                ..current
            },
        ] {
            let sr::Advice::Recommend {
                plan,
                change: sr::Change::Rollback,
            } = checked(policy.advise(
                b,
                sr::Snapshot {
                    measurement: Some(&measurement),
                    ..next
                },
            ))?
            else {
                return Err("expected rollback".into());
            };
            assert_eq!(plan.setting, sr::Setting::OFF);
        }
        Ok(())
    })
}

#[test]
fn stale_trial_and_invalid_measurements() -> Test {
    with_grant(|owner, grant| {
        let ad = advertisement(&grant, 990)?;
        let baseline = baseline(ad.identity)?;
        let policy = feedback()?;
        let b = checked(budget(owner, ad, hardware(), 1100))?;
        let plan = checked(b.plan(sr::Setting {
            non_srg: Some(offset(1)?),
            srg: None,
        }))?;
        let (current, trial) = trial(&baseline, plan, sr::Group::NonSrg);
        let next = sr::Snapshot {
            now: stamp(1100),
            applied: current.applied,
            measurement: Some(&current),
            trial: Some(&trial),
            last_rollback: None,
        };
        assert!(matches!(
            policy.advise(
                b,
                sr::Snapshot {
                    measurement: Some(&sr::Measurement {
                        classified: false,
                        ..current
                    }),
                    ..next
                }
            ),
            Ok(sr::Advice::Recommend {
                change: sr::Change::Disable,
                ..
            })
        ));
        assert_eq!(
            policy.advise(
                b,
                sr::Snapshot {
                    now: stamp(1101),
                    ..next
                }
            ),
            Err(sr::Error::Stale)
        );
        assert_eq!(
            policy.advise(
                b,
                sr::Snapshot {
                    trial: Some(&sr::Trial {
                        experimental: nz(3),
                        ..trial
                    }),
                    ..next
                }
            ),
            Err(sr::Error::Stale)
        );
        assert_eq!(
            policy.advise(
                b,
                sr::Snapshot {
                    measurement: Some(&sr::Measurement {
                        own: 1001,
                        ..current
                    }),
                    ..next
                }
            ),
            Err(sr::Error::Invalid)
        );
        Ok(())
    })
}

#[test]
fn peer_policy_requires_original_client_authority() -> Test {
    let channels = [entry(ch(Band::Ghz5, 36))];
    let rules = [rule(5_170_000, 5_190_000, 20_000)];
    let mut rf = checked(authority(
        policy(&channels, &rules),
        [DfsSlot::empty(); 1],
        [GrantSlot::empty(); 2],
        [NetworkSlot::empty(); 1],
    ))?;
    let mut owner = rf.owner();
    let channel = checked(def(Band::Ghz5, 36))?;
    let bssid = [2, 0, 0, 0, 0, 1];
    let network = checked(owner.authorize_network(
        NetworkEvidence {
            bssid,
            class: PowerClass::Legacy,
            channel,
            limits: Limits::default(),
            expires_ms: DAY,
        },
        0,
    ))?;
    let grant = checked(owner.request(tx(channel, Operation::Client(network), DAY), 0))?;
    let ad = sr::Advertisement {
        origin: sr::Origin::Peer(bssid),
        ..advertisement(&grant, 990)?
    };
    assert!(budget(&mut owner, ad, hardware(), 1000).is_ok());
    assert_eq!(
        budget(
            &mut owner,
            sr::Advertisement {
                origin: sr::Origin::Peer([2, 0, 0, 0, 0, 2]),
                ..ad
            },
            hardware(),
            1001
        ),
        Err(sr::Error::Unsupported)
    );
    assert_eq!(
        budget(
            &mut owner,
            sr::Advertisement {
                origin: sr::Origin::LocalAp,
                ..ad
            },
            hardware(),
            1002
        ),
        Err(sr::Error::Unsupported)
    );
    assert_eq!(
        budget(
            &mut owner,
            ad,
            sr::Hardware {
                revision: nz(6),
                ..hardware()
            },
            1003
        ),
        Err(sr::Error::Stale)
    );
    checked(owner.withdraw_network(network, 1004))?;
    assert!(matches!(
        budget(&mut owner, ad, hardware(), 1005),
        Err(sr::Error::Authority(_))
    ));
    Ok(())
}

#[test]
fn unsafe_applied_power_and_device_ownership_never_authorize_host_change() -> Test {
    with_grant(|owner, grant| {
        let ad = advertisement(&grant, 990)?;
        let b = checked(budget(owner, ad, hardware(), 1000))?;
        let policy = feedback()?;
        let mut baseline = baseline(ad.identity)?;
        baseline.applied.owner = sr::TransitionOwner::Device;
        let snapshot = sr::Snapshot {
            now: stamp(1000),
            applied: baseline.applied,
            measurement: Some(&baseline),
            trial: None,
            last_rollback: None,
        };
        assert!(matches!(
            policy.advise(b, snapshot),
            Ok(sr::Advice::Observe {
                change: sr::Change::Explore { .. },
                ..
            })
        ));
        let setting = sr::Setting {
            non_srg: Some(offset(10)?),
            srg: Some(offset(10)?),
        };
        let plan = checked(b.plan(setting))?;
        assert!(
            sr::AppliedPower::PerClass {
                ordinary_mbm: 2300,
                non_srg_mbm: Some(900),
                srg_mbm: Some(1400)
            }
            .fits(&plan)
        );
        assert!(!sr::AppliedPower::Common(901).fits(&plan));
        assert!(!sr::AppliedPower::Common(-1001).fits(&plan));
        assert!(
            !sr::AppliedPower::PerClass {
                ordinary_mbm: 2300,
                non_srg_mbm: Some(900),
                srg_mbm: None
            }
            .fits(&plan)
        );
        let applied = sr::Applied {
            setting,
            power: sr::AppliedPower::Common(2300),
            ..baseline.applied
        };
        assert!(matches!(
            policy.advise(
                b,
                sr::Snapshot {
                    applied,
                    measurement: None,
                    ..snapshot
                }
            ),
            Ok(sr::Advice::Observe {
                change: sr::Change::Disable,
                ..
            })
        ));
        let applied = sr::Applied {
            power: sr::AppliedPower::Common(900),
            ..applied
        };
        assert!(matches!(
            policy.advise(
                b,
                sr::Snapshot {
                    applied,
                    measurement: None,
                    ..snapshot
                }
            ),
            Ok(sr::Advice::Observe {
                change: sr::Change::Disable,
                ..
            })
        ));
        Ok(())
    })
}
