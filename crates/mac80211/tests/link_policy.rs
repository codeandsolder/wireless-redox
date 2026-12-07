// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU16, NonZeroU32, NonZeroU64};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    link_policy::{self as policy, *},
    link_reconfiguration::{Id, Mld},
    mlme::topology::{Address, LINK_COUNT},
    service_policy::Flow,
    telemetry::{Clock, Scope, Stamp},
    tid_link::{self, BssTime, Direction, Element, Eligibility, Mapping, TIDS, Width},
    tx_scheduler::{Ac, Priority},
};

type Test<T = ()> = core::result::Result<T, String>;
fn check<T, E: core::fmt::Debug>(r: core::result::Result<T, E>) -> Test<T> {
    r.map_err(|e| format!("{e:?}"))
}
const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}
const fn nz32(n: u32) -> NonZeroU32 {
    match NonZeroU32::new(n) {
        Some(n) => n,
        None => NonZeroU32::MIN,
    }
}
const CLOCK: Clock = Clock {
    domain: nz(99),
    hz: nz(1_000_000),
};
const NOW: u64 = 10_000;
const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: CLOCK,
        ticks,
    }
}
fn mld() -> Test<Mld> {
    Ok(Mld {
        device: nz(1),
        interface: nz(2),
        peer: nz(3),
        local: Address::new([2, 0, 0, 0, 0, 1]).ok_or("local")?,
        remote: Address::new([2, 0, 0, 0, 0, 2]).ok_or("remote")?,
    })
}
fn priority() -> Test<Priority> {
    Ok(Priority {
        tid: Tid::new(0).ok_or("TID")?,
        ac: Ac::BestEffort,
    })
}
fn params() -> Policy {
    Policy {
        max_age_ns: nz(1_000_000),
        min_window_ns: nz(100_000),
        min_dwell_ns: 0,
        hysteresis_us: 0,
        starvation_ns: nz(5_000_000),
        fallback: Fallback {
            goodput_bps: nz(8_000_000),
            p99_delay_us: 500,
            pending_us: 100,
            queued_bytes: 4096,
            retry_permille: 200,
            busy_permille: 800,
            power_mw: 500,
        },
        weights: Weights {
            unknown_us: 100,
            ..Weights::default()
        },
    }
}
const fn metrics(rate: u64) -> Metrics {
    Metrics {
        goodput_bps: Some(rate),
        p99_delay_us: Some(0),
        pending_us: Some(0),
        queued_bytes: Some(0),
        retry_permille: Some(0),
        busy_permille: Some(0),
        power_mw: Some(0),
    }
}
fn link(mld: Mld, number: u8, rate: u64) -> Link {
    let lifetime = nz(10 + u64::from(number));
    let radio = nz(20 + u64::from(number));
    Link {
        id: Id {
            mld,
            number,
            lifetime,
        },
        radio,
        admission: Admission::Resident,
        tx_conflicts: Some(Conflict { tx: 0, rx: 0 }),
        prepare_conflicts: None,
        observation: Some(Observation {
            scope: Scope {
                device: mld.device,
                radio,
                interface: Some(mld.interface),
                link: Some(lifetime),
                peer: Some(mld.peer),
            },
            ac: Ac::BestEffort,
            start: stamp(NOW - 500),
            end: stamp(NOW - 100),
            metrics: metrics(rate),
        }),
        eligible_since: None,
        last_service: None,
    }
}
fn setup() -> Test<([Option<Link>; LINK_COUNT], tid_link::Authority)> {
    let owner = mld()?;
    let mut links = [None; LINK_COUNT];
    links[0] = Some(link(owner, 0, 80_000_000));
    links[1] = Some(link(owner, 1, 160_000_000));
    links[2] = Some(link(owner, 2, 40_000_000));
    let tt = links.map(|link| {
        link.map(|link| tid_link::Link {
            incarnation: link.id.lifetime,
            clock: Clock {
                domain: link.id.lifetime,
                hz: nz(1_000_000),
            },
        })
    });
    Ok((links, check(tid_link::Authority::new(owner.peer, &tt))?))
}
fn eligibility(map: &mut tid_link::Authority) -> Test<Eligibility> {
    check(map.eligibility(Direction::Uplink, 0, &[]))
}
fn snapshot<'a>(links: &'a [Option<Link>; LINK_COUNT], map: &'a Eligibility) -> Test<Snapshot<'a>> {
    Ok(Snapshot {
        mld: mld()?,
        mapping: map,
        direction: Direction::Uplink,
        priority: priority()?,
        now: stamp(NOW),
        ordering: 7,
        activity: Activity::default(),
        links,
        current: None,
    })
}
fn head(deadline: Option<u64>) -> Head {
    Head {
        bytes: nz32(1500),
        deadline: deadline.map(stamp),
    }
}
fn choice(decision: Decision) -> Test<Choice> {
    match decision {
        Decision::Transmit(choice) | Decision::Prepare(choice) => Ok(choice),
        Decision::Hold => Err("hold".into()),
    }
}
fn edit(links: &mut [Option<Link>; LINK_COUNT], number: usize) -> Test<&mut Link> {
    links[number].as_mut().ok_or_else(|| "link".into())
}

#[test]
fn actual_directional_mapping_and_exact_incarnations() -> Test {
    let (mut links, mut map) = setup()?;
    let mut explicit = [None; TIDS];
    explicit[0] = NonZeroU16::new(1);
    let element = check(Element::new(
        Direction::Uplink,
        Mapping::Explicit(explicit),
        Width::Two,
        None,
        None,
    ))?;
    let original = links[0].ok_or("link")?;
    check(map.advertise(
        BssTime {
            id: 0,
            incarnation: original.id.lifetime,
            stamp: Stamp {
                clock: Clock {
                    domain: original.id.lifetime,
                    hz: nz(1_000_000),
                },
                ticks: 1,
            },
        },
        &[element],
    ))?;
    let allowed = eligibility(&mut map)?;
    assert_eq!(allowed.live(), 1);
    assert_eq!(allowed.resident(), 1);
    assert_eq!(
        choice(check(policy::select(
            &snapshot(&links, &allowed)?,
            &params(),
            head(None)
        ))?)?
        .id
        .number,
        0
    );
    let wrong = check(map.eligibility(Direction::Downlink, 0, &[]))?;
    assert_eq!(
        policy::select(&snapshot(&links, &wrong)?, &params(), head(None)),
        Err(Error::Invalid)
    );
    edit(&mut links, 0)?.id.lifetime = nz(900);
    assert_eq!(
        policy::select(&snapshot(&links, &allowed)?, &params(), head(None)),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn dormant_preparation_is_distinct_from_actual_tx_and_closed_link() -> Test {
    let (mut links, mut map) = setup()?;
    let id = links[1].ok_or("link")?.id;
    check(map.set_disabled(1, id.lifetime, true))?;
    let allowed = eligibility(&mut map)?;
    assert_eq!(allowed.live(), 7);
    assert_eq!(allowed.resident(), 5);
    // A falsely resident snapshot cannot override the real disabled map.
    assert_eq!(
        choice(check(policy::select(
            &snapshot(&links, &allowed)?,
            &params(),
            head(None)
        ))?)?
        .id
        .number,
        0
    );
    edit(&mut links, 1)?.admission = Admission::Prepare {
        transition_us: nz32(10),
    };
    let result = check(policy::select(
        &snapshot(&links, &allowed)?,
        &params(),
        head(None),
    ))?;
    assert!(matches!(result,Decision::Prepare(c) if c.id==id && c.estimate.completion_us==85));
    // The prospective transition cannot displace already reserved activity.
    let mut s = snapshot(&links, &allowed)?;
    s.activity.tx = 1;
    assert!(
        matches!(check(policy::select(&s,&params(),head(None)))?,Decision::Transmit(c) if c.id.number==0)
    );
    let tt = links.map(|link| {
        link.map(|link| tid_link::Link {
            incarnation: link.id.lifetime,
            clock: Clock {
                domain: link.id.lifetime,
                hz: nz(1_000_000),
            },
        })
    });
    check(map.topology(map.revision(), &tt, 5))?;
    let closed = eligibility(&mut map)?;
    assert_eq!(closed.live(), 5);
    assert!(
        matches!(check(policy::select(&snapshot(&links,&closed)?,&params(),head(None)))?,Decision::Transmit(c) if c.id.number==0)
    );
    Ok(())
}

#[test]
fn directional_conflicts_and_ordering_gates_exhaustive() -> Test {
    let (mut links, mut map) = setup()?;
    let allowed = eligibility(&mut map)?;
    // Link 0 conflicts only with TX on link 1; link 1 only RX on link 2.
    // Unknown link 2 concurrency requires no other activity.
    edit(&mut links, 0)?.tx_conflicts = Some(Conflict { tx: 2, rx: 0 });
    edit(&mut links, 1)?.tx_conflicts = Some(Conflict { tx: 0, rx: 4 });
    edit(&mut links, 2)?.tx_conflicts = None;
    for ordering in 0..8 {
        for tx in 0..8 {
            for rx in 0..8 {
                let mut s = snapshot(&links, &allowed)?;
                s.ordering = ordering;
                s.activity = Activity { tx, rx };
                // Eligibility is a safety requirement; ranking eligible
                // links is policy and can improve independently.
                let allowed = [
                    ordering & 1 != 0 && tx & 2 == 0,
                    ordering & 2 != 0 && rx & 4 == 0,
                    ordering & 4 != 0 && (tx | rx).trailing_zeros() >= 2,
                ];
                match check(policy::select(&s, &params(), head(None)))? {
                    Decision::Transmit(c) => {
                        assert_eq!(allowed.get(usize::from(c.id.number)), Some(&true));
                        assert_eq!(links[usize::from(c.id.number)].ok_or("link")?.id, c.id);
                    }
                    Decision::Hold => assert!(!allowed.into_iter().any(|a| a)),
                    Decision::Prepare(_) => {
                        return Err("resident-only fixture must not prepare".into());
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn stale_and_unknown_metrics_are_explicit_and_never_optimistic_zero() -> Test {
    let (mut links, mut map) = setup()?;
    let allowed = eligibility(&mut map)?;
    let fast = edit(&mut links, 1)?;
    let observation = fast.observation.as_mut().ok_or("observation")?;
    observation.scope.link = Some(nz(999));
    let mut s = snapshot(&links, &allowed)?;
    s.ordering = 2;
    let c = choice(check(policy::select(&s, &params(), head(None)))?)?;
    assert_eq!(c.estimate.fallback_fields, 7);
    assert_eq!(c.estimate.observed_at, None);
    assert_eq!(c.estimate.completion_us, 1600);
    assert_eq!(c.estimate.score_us, 2300);
    let obs = edit(&mut links, 1)?
        .observation
        .as_mut()
        .ok_or("observation")?;
    obs.scope.link = Some(nz(11));
    obs.metrics.goodput_bps = Some(0);
    obs.metrics.power_mw = None;
    let mut s = snapshot(&links, &allowed)?;
    s.ordering = 2;
    let c = choice(check(policy::select(&s, &params(), head(None)))?)?;
    assert_eq!(c.estimate.fallback_fields, 1);
    assert_eq!(c.estimate.completion_us, u64::MAX);
    assert_eq!(c.estimate.observed_at, Some(stamp(NOW - 100)));
    edit(&mut links, 1)?
        .observation
        .as_mut()
        .ok_or("observation")?
        .end = stamp(NOW - 2000);
    let mut s = snapshot(&links, &allowed)?;
    s.ordering = 2;
    assert_eq!(
        choice(check(policy::select(&s, &params(), head(None)))?)?
            .estimate
            .fallback_fields,
        7
    );
    Ok(())
}

#[test]
fn hysteresis_fairness_and_missed_deadline_do_not_override_gates() -> Test {
    let (mut links, mut map) = setup()?;
    let allowed = eligibility(&mut map)?;
    let mut p = params();
    p.min_dwell_ns = 1_000_000;
    p.hysteresis_us = 100;
    let original = links[0].ok_or("link")?.id;
    let mut s = snapshot(&links, &allowed)?;
    s.current = Some(Current {
        id: original,
        since: stamp(NOW - 1),
    });
    let c = choice(check(policy::select(&s, &p, head(None)))?)?;
    assert_eq!((c.id.number, c.preference), (0, Preference::Hysteresis));
    // Only the faster link can meet the target; even if all miss, prefer the fastest.
    for target in [NOW + 100, NOW + 10, NOW - 1] {
        assert_eq!(
            choice(check(policy::select(&s, &p, head(Some(target))))?)?
                .id
                .number,
            1
        );
    }
    edit(&mut links, 2)?.eligible_since = Some(stamp(0));
    let mut s = snapshot(&links, &allowed)?;
    s.current = Some(Current {
        id: original,
        since: stamp(NOW - 1),
    });
    let c = choice(check(policy::select(&s, &p, head(None)))?)?;
    assert_eq!((c.id.number, c.preference), (2, Preference::Starvation));
    s.ordering = 3;
    assert_eq!(
        choice(check(policy::select(&s, &p, head(None)))?)?
            .id
            .number,
        0
    );
    edit(&mut links, 0)?
        .observation
        .as_mut()
        .ok_or("obs")?
        .metrics
        .goodput_bps = Some(0);
    let mut s = snapshot(&links, &allowed)?;
    s.ordering = 3;
    s.current = Some(Current {
        id: original,
        since: stamp(NOW - 1),
    });
    assert_eq!(
        choice(check(policy::select(&s, &p, head(None)))?)?
            .id
            .number,
        1
    );
    Ok(())
}

#[test]
fn scoring_queue_retry_busy_power_and_transition_without_double_counting() -> Test {
    let (mut links, mut map) = setup()?;
    let allowed = eligibility(&mut map)?;
    let mut p = params();
    p.weights = Weights {
        retry_us: 100,
        busy_us: 200,
        queue_us_per_kib: 10,
        energy_us_per_uj: 2,
        unknown_us: 0,
    };
    let obs = edit(&mut links, 1)?.observation.as_mut().ok_or("obs")?;
    obs.metrics = Metrics {
        goodput_bps: Some(160_000_000),
        p99_delay_us: Some(200),
        pending_us: Some(50),
        queued_bytes: Some(2049),
        retry_permille: Some(500),
        busy_permille: Some(250),
        power_mw: Some(1000),
    };
    let mut s = snapshot(&links, &allowed)?;
    s.ordering = 2;
    let c = choice(check(policy::select(&s, &p, head(None)))?)?;
    // max(50+75,200)=200us; retry50+busy50+queue30+energy400.
    assert_eq!(c.estimate.completion_us, 200);
    assert_eq!(c.estimate.score_us, 730);
    edit(&mut links, 1)?
        .observation
        .as_mut()
        .ok_or("obs")?
        .metrics
        .retry_permille = Some(1001);
    assert_eq!(
        policy::select(&snapshot(&links, &allowed)?, &p, head(None)),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn clock_wrap_foreign_deadline_and_retired_current_are_handled() -> Test {
    let (links, mut map) = setup()?;
    let allowed = eligibility(&mut map)?;
    let mut s = snapshot(&links, &allowed)?;
    s.now = stamp(u64::MAX - 49);
    s.ordering = 2;
    let p = params();
    let result = choice(check(policy::select(&s, &p, head(Some(100))))?)?;
    assert_eq!(result.estimate.fallback_fields, 7);
    let foreign = Stamp {
        clock: Clock {
            domain: nz(501),
            ..CLOCK
        },
        ticks: 100,
    };
    assert_eq!(
        policy::select(
            &s,
            &p,
            Head {
                bytes: nz32(1500),
                deadline: Some(foreign)
            }
        ),
        Err(Error::Clock)
    );
    let mut original = links[1].ok_or("link")?.id;
    original.lifetime = nz(555);
    s.current = Some(Current {
        id: original,
        since: stamp(u64::MAX - 50),
    });
    assert_eq!(policy::select(&s, &p, head(None)), Err(Error::Stale));
    Ok(())
}

const fn scan_request() -> scan::Request {
    scan::Request {
        id: nz(1),
        requested: stamp(0),
        deadline: stamp(10_000),
        duration_us: nz32(1000),
        max_deferral_us: 5000,
    }
}
fn demand(continuity: scan::Continuity, pause: scan::Pause) -> Test<scan::Demand> {
    let owner = mld()?;
    Ok(scan::Demand {
        flow: Flow {
            interface: owner.interface,
            peer: owner.peer,
            tid: priority()?.tid,
        },
        queued_bytes: 1000,
        continuity,
        pause,
    })
}

#[test]
fn scans_defer_load_only_until_slack_and_never_override_armed_or_service() -> Test {
    use scan::{Continuity as C, Decision as D, Gate as G, Pause as P, Reason as R};
    let request = scan_request();
    let load = demand(C::Interrupted, P::BestEffort)?;
    assert_eq!(
        scan::advise(request, stamp(1000), G::Ready, &[load]),
        Ok(D::Defer {
            reason: R::Load,
            latest_start_in_us: 4000
        })
    );
    assert_eq!(
        scan::advise(request, stamp(5000), G::Ready, &[load]),
        Ok(D::Start { forced: true })
    );
    assert_eq!(
        scan::advise(request, stamp(9000), G::Ready, &[load]),
        Ok(D::Start { forced: true })
    );
    assert_eq!(
        scan::advise(request, stamp(9000), G::Busy, &[load]),
        Ok(D::Blocked(R::Radio))
    );
    assert_eq!(
        scan::advise(request, stamp(9001), G::Ready, &[load]),
        Ok(D::Expired)
    );
    assert_eq!(
        scan::advise(request, stamp(5000), G::Forbidden, &[]),
        Ok(D::Blocked(R::Radio))
    );
    let reserved = scan::Demand {
        queued_bytes: 0,
        ..demand(C::Interrupted, P::BoundedUs(999))?
    };
    assert_eq!(
        scan::advise(request, stamp(9000), G::Ready, &[reserved]),
        Ok(D::Blocked(R::Service))
    );
    let idle = scan::Demand {
        queued_bytes: 0,
        ..load
    };
    assert_eq!(
        scan::advise(request, stamp(1000), G::Ready, &[idle]),
        Ok(D::Start { forced: false })
    );
    let constrained = demand(C::Interrupted, P::BoundedUs(999))?;
    assert_eq!(
        scan::advise(request, stamp(5000), G::Ready, &[constrained]),
        Ok(D::Defer {
            reason: R::Service,
            latest_start_in_us: 4000
        })
    );
    assert_eq!(
        scan::advise(request, stamp(9000), G::Ready, &[constrained]),
        Ok(D::Blocked(R::Service))
    );
    assert_eq!(
        scan::advise(
            request,
            stamp(1000),
            G::Ready,
            &[demand(C::Alternate, P::Unknown)?]
        ),
        Ok(D::Start { forced: false })
    );
    assert_eq!(
        scan::advise(
            request,
            stamp(1000),
            G::Ready,
            &[demand(C::Interrupted, P::BoundedUs(1000))?]
        ),
        Ok(D::Start { forced: false })
    );
    let request = scan::Request {
        requested: stamp(u64::MAX - 999),
        deadline: stamp(9000),
        ..request
    };
    assert_eq!(
        scan::advise(request, stamp(4000), G::Ready, &[load]),
        Ok(D::Start { forced: true })
    );
    Ok(())
}
