// SPDX-License-Identifier: GPL-2.0-only
//! Measured power recommendations against actual completed mode changes.

use super::*;
use wireless_mac80211::{
    link_policy::Metrics,
    smps::power::{Candidate, Choice, Observation, Policy, Power, Service},
};

struct Fixture {
    authority: Authority,
    ctx: Context,
    policy: Policy,
    baseline: Observation,
    candidate: Candidate,
}

impl Fixture {
    fn new() -> Test<Self> {
        let local = mode(4, 2, Width::Mhz80, Smps::Static)?;
        let init = initial(
            Role::Station,
            local,
            Mode {
                smps: Smps::Off,
                ..local
            },
        )?;
        let ctx = ctx(&init)?;
        let mut authority = check(Authority::new(init))?;
        let policy = Policy {
            max_age_ns: nz(200_000_000)?,
            min_window_ns: nz(20_000_000)?,
            min_dwell_ns: nz(50_000_000)?,
            min_saving_mw: NonZeroU32::new(25).ok_or("saving")?,
            service: [Some(Service {
                min_goodput_bps: nz(1_000_000)?,
                max_p99_delay_us: nz(500)?,
            }); 4],
        };
        let observed = Observation {
            point: check(authority.power_point(ctx))?,
            workload: nz(81)?,
            start: time(0)?,
            end: time(20)?,
            power: Power {
                lower_mw: 190,
                upper_mw: 210,
            },
            metrics: [Metrics {
                goodput_bps: Some(2_000_000),
                p99_delay_us: Some(100),
                ..Metrics::default()
            }; 4],
        };
        let effect =
            check(authority.begin(Change::Smps(Request::Fixed(Smps::Off)), ctx, time(21)?))?;
        assert_eq!(authority.power_point(ctx), Err(Error::Busy));
        let effect = finish(
            &mut authority,
            effect,
            Step::Prepare,
            ctx,
            22,
            Completion::ChainsApplied,
        )?;
        assert_eq!(authority.power_point(ctx), Err(Error::Busy));
        assert_eq!(
            finish(
                &mut authority,
                effect,
                Step::Notify,
                ctx,
                24,
                Completion::Acknowledged
            )?,
            Effect::None
        );
        let baseline = Observation {
            point: check(authority.power_point(ctx))?,
            start: time(30)?,
            end: time(60)?,
            power: Power {
                lower_mw: 290,
                upper_mw: 310,
            },
            ..observed
        };
        Ok(Self {
            authority,
            ctx,
            policy,
            baseline,
            candidate: Candidate {
                change: Change::Smps(Request::Fixed(Smps::Static)),
                observed,
            },
        })
    }

    fn choose(&self, ms: u64, candidates: &[Candidate]) -> Test<Option<Choice>> {
        check(self.policy.choose(
            &self.authority,
            self.ctx,
            time(ms)?,
            self.baseline.workload,
            &self.baseline,
            candidates,
        ))
    }
}

#[test]
fn measured_power_advice_prefers_demonstrated_saving_not_unqualified_alternatives() -> Test {
    let f = Fixture::new()?;
    let qualified = f.candidate;
    let history = qualified.observed;
    let mut unknown = qualified;
    unknown.observed.metrics[0].p99_delay_us = None;
    unknown.observed.power = Power {
        lower_mw: 0,
        upper_mw: 5,
    };
    let foreign = Candidate {
        observed: Observation {
            workload: nz(82)?,
            ..history
        },
        ..qualified
    };
    let slow = Candidate {
        observed: Observation {
            metrics: [Metrics {
                goodput_bps: Some(1000),
                ..history.metrics[0]
            }; 4],
            power: Power {
                lower_mw: 0,
                upper_mw: 5,
            },
            ..history
        },
        ..qualified
    };
    let overlap = Candidate {
        observed: Observation {
            end: time(31)?,
            ..history
        },
        ..qualified
    };
    let uncertain = Candidate {
        observed: Observation {
            power: Power {
                lower_mw: 10,
                upper_mw: 280,
            },
            ..history
        },
        ..qualified
    };
    let malformed = Candidate {
        observed: Observation {
            power: Power {
                lower_mw: 200,
                upper_mw: 5,
            },
            ..history
        },
        ..qualified
    };
    let wrong = Candidate {
        change: Change::Smps(Request::Fixed(Smps::Dynamic)),
        ..qualified
    };
    let before = f.authority.view();
    let candidates = [unknown, foreign, slow, overlap, uncertain, malformed, wrong];
    assert_eq!(f.choose(80, &candidates)?, None);
    assert_eq!(f.choose(79, &[qualified])?, None);
    assert_eq!(
        f.choose(80, &[qualified])?,
        Some(Choice {
            index: 0,
            saved_mw: 80
        })
    );
    assert_eq!(f.authority.view(), before);
    Ok(())
}

#[test]
fn current_workload_context_and_freshness_gate_power_advice() -> Test {
    let f = Fixture::new()?;
    let candidates = [f.candidate];
    assert_eq!(f.choose(221, &candidates)?, None);
    assert_eq!(
        check(f.policy.choose(
            &f.authority,
            f.ctx,
            time(80)?,
            nz(82)?,
            &f.baseline,
            &candidates
        ))?,
        None
    );
    assert_eq!(
        f.policy.choose(
            &f.authority,
            Context {
                admission: Admission::Blocked,
                ..f.ctx
            },
            time(80)?,
            f.baseline.workload,
            &f.baseline,
            &candidates
        ),
        Err(Error::Blocked)
    );
    let tdls = Context {
        managed: Managed {
            tdls: true,
            ..f.ctx.managed
        },
        ..f.ctx
    };
    assert_eq!(
        check(f.policy.choose(
            &f.authority,
            tdls,
            time(80)?,
            f.baseline.workload,
            &f.baseline,
            &candidates
        ))?,
        None
    );
    let mut stale = f.baseline;
    stale.end = time(90)?;
    assert_eq!(
        check(f.policy.choose(
            &f.authority,
            f.ctx,
            time(80)?,
            f.baseline.workload,
            &stale,
            &candidates
        ))?,
        None
    );
    Ok(())
}

#[test]
fn returning_to_same_mode_does_not_revive_previous_baseline() -> Test {
    let mut f = Fixture::new()?;
    let candidates = [f.candidate];
    assert!(f.choose(80, &candidates)?.is_some());
    let a = &mut f.authority;
    let effect = check(a.begin(f.candidate.change, f.ctx, time(81)?))?;
    let effect = finish(a, effect, Step::Notify, f.ctx, 82, Completion::Acknowledged)?;
    assert_eq!(
        finish(
            a,
            effect,
            Step::Finalize,
            f.ctx,
            84,
            Completion::ChainsApplied
        )?,
        Effect::None
    );
    let effect = check(a.begin(Change::Smps(Request::Fixed(Smps::Off)), f.ctx, time(86)?))?;
    let effect = finish(
        a,
        effect,
        Step::Prepare,
        f.ctx,
        87,
        Completion::ChainsApplied,
    )?;
    assert_eq!(
        finish(a, effect, Step::Notify, f.ctx, 89, Completion::Acknowledged)?,
        Effect::None
    );
    assert_eq!(check(a.power_point(f.ctx))?.mode(), f.baseline.point.mode());
    assert_eq!(f.choose(100, &candidates)?, None);
    Ok(())
}
