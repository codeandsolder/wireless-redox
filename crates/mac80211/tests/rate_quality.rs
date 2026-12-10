// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU32, NonZeroU64};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    rate_quality::{
        self as rq,
        chain::{self, Ack, Chain, Stage},
        probe, signal, *,
    },
    telemetry::{Clock, Scope, Stamp, Unit},
};

type Test<T = ()> = Result<T, String>;
fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> Test<T> {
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
    domain: nz(10),
    hz: nz(1_000_000_000),
};
const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: CLOCK,
        ticks,
    }
}
const SCOPE: Scope = Scope {
    device: nz(1),
    radio: nz(2),
    interface: Some(nz(3)),
    link: Some(nz(4)),
    peer: Some(nz(5)),
};
const RATE: Rate = Rate {
    phy: Phy::He,
    format: Some(Format::HeSu),
    index: Index::Mcs(5),
    nss: Some(nz32(2)),
    gi_ns: Some(nz32(800)),
    width_mhz: Some(nz32(80)),
    allocation: Some(Allocation::Full(wireless_ieee80211::phy::Bandwidth::M80)),
    mode: Some(Mode::Su),
    ldpc: Some(true),
    stbc: Some(false),
    dcm: Some(false),
    beamformed: Some(false),
};
const KEY: Key = Key {
    scope: SCOPE,
    traffic: Traffic::NonQos,
    direction: Direction::Tx,
    channel: nz(6),
    chains: ChainDomain::Applied(nz(7)),
    sounding: Some(nz(8)),
    layout: None,
    rate: RATE,
    size_class: SizeClass::Range {
        min: 128,
        max: 1500,
    },
};
const fn fraction(count: u64, total: u64) -> Fraction {
    Fraction {
        count,
        total: nz(total),
    }
}
const fn window(start: u64, end: u64, counts: Counts) -> Window {
    Window {
        key: KEY,
        source: nz(9),
        unit: Unit::Aggregate,
        start: stamp(start),
        end: stamp(end),
        counts,
        uncertainty_ns: Some(2),
    }
}
fn series<const N: usize>(w: &Window, horizon: u64) -> Test<Series<[Slot; N]>> {
    check(Series::new([Slot::default(); N], w, w.end, nz(horizon)))
}
fn snapshot<S: AsRef<[Slot]> + AsMut<[Slot]>>(s: &Series<S>, now: Stamp) -> Test<Snapshot> {
    check(s.snapshot(now))?.ok_or_else(|| "no fresh snapshot".into())
}

#[test]
fn independent_missing_metrics_and_exact_paired_denominators() -> Test {
    let first = window(
        0,
        10,
        Counts {
            success: Some(fraction(3, 5)),
            retry: Some(fraction(1, 4)),
            delivered_bytes: Some(100),
            attempted_bytes: Some(180),
            retry_bytes: Some(80),
            retry_attempts: Some(2),
            airtime_ns: Some(100),
            ..Counts::default()
        },
    );
    let second = Window {
        uncertainty_ns: None,
        ..window(
            20,
            30,
            Counts {
                delivered_bytes: Some(200),
                estimated_airtime_ns: Some(400),
                inferred_success: Some(fraction(5, 6)),
                filtered: Some(2),
                ..Counts::default()
            },
        )
    };
    let third = window(
        35,
        40,
        Counts {
            airtime_ns: Some(1000),
            aborted: Some(1),
            ..Counts::default()
        },
    );
    let fourth = window(
        40,
        50,
        Counts {
            success: Some(fraction(8, 10)),
            delivered_bytes: Some(300),
            attempted_bytes: Some(400),
            airtime_ns: Some(300),
            ..Counts::default()
        },
    );
    let mut series_state = series::<8>(&first, 100)?;
    for w in [&second, &third, &fourth] {
        check(series_state.observe(w, w.end))?;
    }
    let snap = snapshot(&series_state, fourth.end)?;
    let metrics = &snap.metrics;
    let success = metrics.success.ok_or("success")?;
    assert_eq!(success.value, fraction(11, 15));
    assert_eq!(success.value.permille(), Some(733));
    assert_eq!(
        (success.first_tick, success.last_tick, success.coverage_ns),
        (0, 50, 20)
    );
    assert_eq!(metrics.retry.ok_or("retry")?.value, fraction(1, 4));
    assert_eq!(
        metrics.inferred_success.ok_or("inferred")?.value,
        fraction(5, 6)
    );
    assert_eq!(metrics.delivered_bytes.ok_or("bytes")?.value, 600);
    assert_eq!(metrics.delivered_bytes.ok_or("bytes")?.uncertainty_ns, None);
    assert_eq!(metrics.airtime_ns.ok_or("airtime")?.value, 1400);
    let measured = metrics.measured_efficiency.ok_or("paired measured")?;
    assert_eq!(
        measured.value,
        ByteAirtime {
            delivered_bytes: 400,
            airtime_ns: 400
        }
    );
    assert_eq!(measured.value.bps(), Some(8_000_000_000));
    assert_eq!(measured.coverage_ns, 20);
    assert_eq!(measured.uncertainty_ns, Some(2));
    assert_eq!(
        metrics
            .estimated_efficiency
            .ok_or("paired estimated")?
            .value
            .bps(),
        Some(4_000_000_000)
    );
    assert_eq!(metrics.filtered.ok_or("filtered")?.value, 2);
    assert_eq!(metrics.aborted.ok_or("aborted")?.value, 1);
    assert!(metrics.rts_failure.is_none());
    assert_eq!(snap.intervals, 4);
    assert!(!snap.history_truncated);
    Ok(())
}

#[test]
fn retained_fresh_intervals_expire_independently_and_capacity_is_visible() -> Test {
    let count = |n| Counts {
        success: Some(fraction(n, 10)),
        ..Counts::default()
    };
    let first = window(0, 5, count(1));
    let mut s = series::<3>(&first, 30)?;
    for (a, b, n) in [(10, 15, 2), (20, 25, 3), (25, 30, 4)] {
        check(s.observe(&window(a, b, count(n)), stamp(b)))?;
    }
    let snap = snapshot(&s, stamp(30))?;
    assert!(snap.history_truncated);
    assert_eq!(
        snap.metrics.success.ok_or("success")?.value,
        fraction(9, 30)
    );
    assert_eq!(snap.intervals, 3);
    let snap = snapshot(&s, stamp(31))?;
    assert!(!snap.history_truncated);
    assert_eq!(
        snap.metrics.success.ok_or("success")?.value,
        fraction(9, 30)
    );
    let snap = snapshot(&s, stamp(41))?;
    assert_eq!(
        snap.metrics.success.ok_or("success")?.value,
        fraction(7, 20)
    );
    // Expiring the first retained interval must not discard the still-fresh ones.
    check(s.observe(&window(45, 50, count(5)), stamp(50)))?;
    assert_eq!(
        snapshot(&s, stamp(50))?
            .metrics
            .success
            .ok_or("success")?
            .value,
        fraction(12, 30)
    );
    assert!(check(s.snapshot(stamp(81)))?.is_none());
    Ok(())
}

const fn layout_key() -> Key {
    Key {
        layout: Some(LayoutContext {
            geometry: nz(1),
            layout: nz(2),
            resource: [1, 0, 0, 0],
            association: nz(3),
            capability: nz(4),
            mode_owner: nz(5),
            mode_revision: 0,
        }),
        ..KEY
    }
}

fn distinct_keys() -> Test<[Key; 18]> {
    Ok([
        Key {
            rate: Rate {
                gi_ns: None,
                ..RATE
            },
            ..KEY
        },
        Key {
            rate: Rate {
                index: Index::Mcs(4),
                ..RATE
            },
            ..KEY
        },
        Key {
            rate: Rate {
                nss: Some(nz32(1)),
                ..RATE
            },
            ..KEY
        },
        Key {
            rate: Rate {
                width_mhz: Some(nz32(40)),
                ..RATE
            },
            ..KEY
        },
        Key {
            rate: Rate {
                mode: Some(Mode::Ofdma),
                ..RATE
            },
            ..KEY
        },
        Key {
            rate: Rate {
                beamformed: Some(true),
                ..RATE
            },
            ..KEY
        },
        Key {
            rate: Rate { ldpc: None, ..RATE },
            ..KEY
        },
        Key {
            size_class: SizeClass::Mixed,
            ..KEY
        },
        Key {
            size_class: SizeClass::Unknown,
            ..KEY
        },
        Key {
            traffic: Traffic::Qos(Tid::new(0).ok_or("TID")?),
            ..KEY
        },
        Key {
            traffic: Traffic::Unknown,
            ..KEY
        },
        Key {
            chains: ChainDomain::Applied(nz(70)),
            ..KEY
        },
        Key {
            channel: nz(60),
            ..KEY
        },
        layout_key(),
        Key {
            sounding: None,
            ..KEY
        },
        Key {
            scope: Scope {
                peer: Some(nz(50)),
                ..SCOPE
            },
            ..KEY
        },
        Key {
            scope: Scope {
                link: Some(nz(40)),
                ..SCOPE
            },
            ..KEY
        },
        Key {
            scope: Scope {
                device: nz(10),
                ..SCOPE
            },
            ..KEY
        },
    ])
}

#[test]
fn no_rate_context_or_accounting_source_aliases() -> Test {
    let a = window(0, 10, Counts::default());
    let mut s = series::<3>(&a, 100)?;
    let next = window(10, 20, Counts::default());
    for key in distinct_keys()?.into_iter().chain([Key {
        direction: Direction::Rx,
        ..KEY
    }]) {
        assert_eq!(
            s.observe(&Window { key, ..next }, next.end),
            Err(rq::Error::Domain)
        );
    }
    assert_eq!(
        s.observe(
            &Window {
                source: nz(99),
                ..next
            },
            next.end
        ),
        Err(rq::Error::Domain)
    );
    assert_eq!(
        s.observe(
            &Window {
                unit: Unit::Packet,
                ..next
            },
            next.end
        ),
        Err(rq::Error::Domain)
    );
    assert_eq!(snapshot(&s, next.end)?.intervals, 1);
    check(s.observe(&next, next.end))?;
    assert_eq!(snapshot(&s, next.end)?.intervals, 2);
    Ok(())
}

#[test]
fn stale_future_overlapping_and_wrong_clock_do_not_mutate() -> Test {
    let a = window(100, 110, Counts::default());
    let mut s = series::<2>(&a, 100)?;
    for w in [
        window(105, 115, Counts::default()),
        window(0, 100, Counts::default()),
        a,
    ] {
        assert_eq!(s.observe(&w, stamp(115)), Err(rq::Error::Stale));
    }
    let b = window(110, 120, Counts::default());
    assert_eq!(s.observe(&b, stamp(119)), Err(rq::Error::Stale));
    let other = Stamp {
        clock: Clock {
            domain: nz(11),
            ..CLOCK
        },
        ..b.end
    };
    assert_eq!(s.observe(&b, other), Err(rq::Error::Stale));
    assert!(check(s.snapshot(other))?.is_none());
    let wrong = Window {
        start: Stamp {
            clock: other.clock,
            ..b.start
        },
        end: other,
        ..b
    };
    assert_eq!(s.observe(&wrong, other), Err(rq::Error::Stale));
    assert_eq!(snapshot(&s, a.end)?.intervals, 1);
    check(s.observe(&b, b.end))?;
    assert_eq!(snapshot(&s, b.end)?.intervals, 2);
    Ok(())
}

#[test]
fn wrapping_ticks_and_single_slot_history() -> Test {
    let first = window(u64::MAX - 15, u64::MAX - 5, Counts::default());
    let mut s = series::<1>(&first, 30)?;
    let second = window(
        u64::MAX - 5,
        4,
        Counts {
            success: Some(fraction(1, 1)),
            ..Counts::default()
        },
    );
    check(s.observe(&second, second.end))?;
    let snap = snapshot(&s, stamp(10))?;
    assert!(snap.history_truncated);
    assert_eq!(snap.metrics.success.ok_or("success")?.coverage_ns, 10);
    assert!(!snapshot(&s, stamp(20))?.history_truncated);
    assert!(check(s.snapshot(stamp(30)))?.is_none());
    let ambiguous = window(4, 5, Counts::default());
    assert_eq!(
        s.observe(&ambiguous, stamp(4 + (1_u64 << 63))),
        Err(rq::Error::Stale)
    );
    Ok(())
}

#[test]
fn malformed_metrics() {
    let good = window(0, 10, Counts::default());
    assert!(matches!(
        Series::new([], &good, good.end, nz(100)),
        Err(rq::Error::Capacity)
    ));
    for counts in [
        Counts {
            success: Some(fraction(11, 10)),
            ..Counts::default()
        },
        Counts {
            inferred_success: Some(fraction(4, 3)),
            ..Counts::default()
        },
        Counts {
            retry: Some(fraction(2, 1)),
            ..Counts::default()
        },
        Counts {
            attempted_bytes: Some(1),
            delivered_bytes: Some(2),
            ..Counts::default()
        },
        Counts {
            attempted_bytes: Some(1),
            retry_bytes: Some(2),
            ..Counts::default()
        },
        Counts {
            success: Some(fraction(0, 1)),
            retry_attempts: Some(2),
            ..Counts::default()
        },
    ] {
        let w = Window { counts, ..good };
        assert!(series::<1>(&w, 100).is_err());
    }
}

#[test]
fn malformed_rate_geometry() {
    for rate in [
        Rate {
            index: Index::Mcs(12),
            ..RATE
        },
        Rate {
            index: Index::Legacy(nz32(60)),
            ..RATE
        },
        Rate {
            format: Some(Format::Vht),
            ..RATE
        },
        Rate {
            allocation: Some(Allocation::Ru(wireless_ieee80211::phy::Ru::R52Plus26)),
            ..RATE
        },
    ] {
        assert!(!rate.valid());
    }
    assert!(
        Rate {
            gi_ns: None,
            ..RATE
        }
        .valid()
    );
    assert!(
        Rate {
            phy: Phy::Ht,
            format: None,
            index: Index::HtSpecial(32),
            ..RATE
        }
        .valid()
    );
    assert!(
        Rate {
            phy: Phy::Eht,
            format: None,
            index: Index::Mcs(15),
            ..RATE
        }
        .valid()
    );
    assert!(
        !Key {
            size_class: SizeClass::Range { min: 2, max: 1 },
            ..KEY
        }
        .valid()
    );
    assert!(
        !Key {
            scope: Scope {
                peer: None,
                ..SCOPE
            },
            ..KEY
        }
        .valid()
    );
}

#[test]
fn widened_arithmetic() {
    assert_eq!(fraction(u64::MAX, u64::MAX).permille(), Some(1000));
    assert_eq!(fraction(2, 1).permille(), None);
    assert_eq!(
        ByteAirtime {
            delivered_bytes: u64::MAX,
            airtime_ns: 1
        }
        .bps(),
        None
    );
    assert_eq!(
        ByteAirtime {
            delivered_bytes: 0,
            airtime_ns: 0
        }
        .bps(),
        None
    );
}

#[test]
fn checked_replay_overflow_recovers_when_old_evidence_expires() -> Test {
    let a = window(
        0,
        5,
        Counts {
            attempted_bytes: Some(u64::MAX),
            ..Counts::default()
        },
    );
    let mut s = series::<2>(&a, 20)?;
    let b = window(
        10,
        15,
        Counts {
            attempted_bytes: Some(1),
            ..Counts::default()
        },
    );
    check(s.observe(&b, b.end))?;
    assert_eq!(s.snapshot(b.end), Err(rq::Error::Overflow));
    assert_eq!(
        snapshot(&s, stamp(21))?
            .metrics
            .attempted_bytes
            .ok_or("bytes")?
            .value,
        1
    );
    Ok(())
}

#[test]
fn retry_chain_preserves_aggregate_estimate_not_per_packet_ack() -> Test {
    let stages = [
        Stage {
            rate: RATE,
            tries: nz32(2),
        },
        Stage {
            rate: Rate {
                index: Index::Mcs(3),
                ..RATE
            },
            tries: nz32(1),
        },
        Stage {
            rate: RATE,
            tries: nz32(3),
        },
    ];
    let ack = Ack::Aggregate {
        mpdus: nz32(16),
        acked: 11,
    };
    let values: Vec<chain::Estimate> = check(Chain::new(&stages, ack))?.ok_or("chain")?.collect();
    assert_eq!(
        values.iter().map(|e| e.success).collect::<Vec<_>>(),
        [fraction(0, 32), fraction(0, 16), fraction(11, 48)]
    );
    for ack in [Ack::NotRequested, Ack::MissingAggregate] {
        assert!(check(Chain::new(&stages, ack))?.is_none());
    }
    assert!(
        Chain::new(
            &stages,
            Ack::Aggregate {
                mpdus: nz32(1),
                acked: 2
            }
        )
        .is_err()
    );
    let huge = [Stage {
        rate: RATE,
        tries: nz32(u32::MAX),
    }];
    let estimate = check(Chain::new(
        &huge,
        Ack::Aggregate {
            mpdus: nz32(u32::MAX),
            acked: u32::MAX,
        },
    ))?
    .ok_or("chain")?
    .next()
    .ok_or("estimate")?;
    assert_eq!(estimate.success.total.get(), u64::from(u32::MAX).pow(2));
    Ok(())
}

const SIGNAL_CONTEXT: signal::Context = signal::Context {
    scope: SCOPE.per_link(),
    channel: KEY.channel,
    chains: nz(7),
    geometry: signal::Geometry::Combined {
        chains: nz32(3),
        subbands: nz32(15),
    },
    calibration: Some(nz(90)),
    temperature_receipt: Some(nz(91)),
};
const SIGNAL: signal::Sample = signal::Sample {
    context: SIGNAL_CONTEXT,
    peer: SCOPE.peer,
    at: stamp(100),
    value: signal::Value::AboveNoiseQdb(80),
    uncertainty_qdb: Some(3),
};
const NOISE: signal::Noise = signal::Noise {
    context: SIGNAL_CONTEXT,
    at: stamp(95),
    qdbm: -392,
    uncertainty_qdb: Some(5),
};

#[test]
fn signal_units_geometry_calibration_and_freshness() -> Test {
    let absolute = SIGNAL
        .absolute(SIGNAL_CONTEXT, SCOPE.peer, Some(NOISE), stamp(110), nz(20))
        .ok_or("absolute")?;
    assert_eq!(
        (absolute.qdbm, absolute.uncertainty_qdb, absolute.noise_at),
        (-312, 8, Some(NOISE.at))
    );
    let native = signal::Sample {
        value: signal::Value::DbmQdb(-312),
        ..SIGNAL
    };
    assert_eq!(
        native
            .absolute(SIGNAL_CONTEXT, SCOPE.peer, None, stamp(110), nz(20))
            .ok_or("native")?
            .qdbm,
        -312
    );
    for value in [signal::Value::Raw(80), signal::Value::RelativeQdb(80)] {
        assert!(
            signal::Sample { value, ..SIGNAL }
                .absolute(SIGNAL_CONTEXT, SCOPE.peer, Some(NOISE), stamp(110), nz(20))
                .is_none()
        );
    }
    let invalid_contexts = [
        signal::Context {
            calibration: Some(nz(92)),
            ..SIGNAL_CONTEXT
        },
        signal::Context {
            temperature_receipt: None,
            ..SIGNAL_CONTEXT
        },
        signal::Context {
            geometry: signal::Geometry::Chain {
                chain: 0,
                subbands: nz32(15),
            },
            ..SIGNAL_CONTEXT
        },
        signal::Context {
            chains: nz(10),
            ..SIGNAL_CONTEXT
        },
    ];
    for context in invalid_contexts {
        assert!(
            SIGNAL
                .absolute(context, SCOPE.peer, Some(NOISE), stamp(110), nz(20))
                .is_none()
        );
        let noise = signal::Noise { context, ..NOISE };
        assert!(
            SIGNAL
                .absolute(SIGNAL_CONTEXT, SCOPE.peer, Some(noise), stamp(110), nz(20))
                .is_none()
        );
    }
    Ok(())
}

#[test]
fn stale_or_unqualified_noise_is_rejected() {
    for noise in [
        signal::Noise {
            at: stamp(89),
            ..NOISE
        },
        signal::Noise {
            at: stamp(111),
            ..NOISE
        },
        signal::Noise {
            uncertainty_qdb: None,
            ..NOISE
        },
        signal::Noise {
            uncertainty_qdb: Some(u16::MAX),
            ..NOISE
        },
        signal::Noise {
            qdbm: i16::MAX,
            ..NOISE
        },
    ] {
        assert!(
            SIGNAL
                .absolute(SIGNAL_CONTEXT, SCOPE.peer, Some(noise), stamp(110), nz(20))
                .is_none()
        );
    }
    assert!(
        SIGNAL
            .absolute(
                SIGNAL_CONTEXT,
                Some(nz(55)),
                Some(NOISE),
                stamp(110),
                nz(20)
            )
            .is_none()
    );
    assert!(
        SIGNAL
            .absolute(SIGNAL_CONTEXT, SCOPE.peer, None, stamp(110), nz(20))
            .is_none()
    );
    assert!(
        SIGNAL
            .absolute(SIGNAL_CONTEXT, SCOPE.peer, Some(NOISE), stamp(121), nz(20))
            .is_none()
    );
}

const PROBE: probe::Policy = probe::Policy {
    same_nss_ns: nz(50),
    alternate_nss_ns: nz(100),
    timeout_ns: nz(20),
    budget: nz32(4),
    min_attempts: nz32(4),
    min_originals: nz32(2),
    min_success_permille: 750,
};
const CANDIDATE: Key = Key {
    rate: Rate {
        index: Index::Mcs(6),
        ..RATE
    },
    ..KEY
};
const ALTERNATE: Key = Key {
    rate: Rate {
        nss: Some(nz32(1)),
        ..RATE
    },
    ..KEY
};

fn completion(
    ticket: probe::Ticket,
    start: u64,
    count: u32,
    successes: Option<Fraction>,
) -> probe::Completion {
    probe::Completion {
        ticket,
        originals: nz32(count),
        attempted_originals: Some(nz32(count)),
        evidence: Window {
            key: ticket.key(),
            ..window(
                start,
                start.wrapping_add(5),
                Counts {
                    success: successes,
                    ..Counts::default()
                },
            )
        },
    }
}

#[test]
fn probe_budget_complete_receipt_and_distinct_nss_intervals() -> Test {
    let mut auth = probe::Authority::new(nz(60));
    let host = probe::Delegation::Host;
    assert_eq!(
        auth.begin(
            probe::Delegation::Firmware,
            KEY,
            CANDIDATE,
            stamp(100),
            PROBE
        ),
        Err(probe::Error::Delegated)
    );
    let first = check(auth.begin(host, KEY, CANDIDATE, stamp(100), PROBE))?;
    assert_eq!(
        auth.begin(host, KEY, ALTERNATE, stamp(101), PROBE),
        Err(probe::Error::Busy)
    );
    check(auth.reserve(host, first, CANDIDATE, nz32(2), stamp(101)))?;
    assert_eq!(
        auth.reserve(host, first, CANDIDATE, nz32(3), stamp(101)),
        Err(probe::Error::Budget)
    );
    assert_eq!(
        auth.reserve(host, first, ALTERNATE, nz32(2), stamp(101)),
        Err(probe::Error::Stale)
    );
    check(auth.reserve(host, first, CANDIDATE, nz32(2), stamp(102)))?;
    let early = completion(first, 102, 2, Some(fraction(2, 2)));
    assert_eq!(auth.finish(&early, stamp(108)), Err(probe::Error::Stale));
    let wrong = completion(first, 102, 4, Some(fraction(5, 5)));
    assert_eq!(auth.finish(&wrong, stamp(108)), Err(probe::Error::Invalid));
    let report = completion(first, 102, 4, Some(fraction(4, 5)));
    assert_eq!(
        check(auth.finish(&report, stamp(108)))?,
        probe::Assessment::Passed
    );
    assert_eq!(auth.finish(&report, stamp(108)), Err(probe::Error::Stale));
    assert_eq!(
        auth.begin(host, KEY, CANDIDATE, stamp(149), PROBE),
        Err(probe::Error::Busy)
    );
    let alternate = check(auth.begin(host, KEY, ALTERNATE, stamp(149), PROBE))?;
    assert!(auth.cancel(alternate));
    assert_eq!(
        auth.begin(host, KEY, ALTERNATE, stamp(248), PROBE),
        Err(probe::Error::Busy)
    );
    let later = check(auth.begin(host, KEY, ALTERNATE, stamp(249), PROBE))?;
    assert_ne!(alternate.identity(), later.identity());
    assert!(!auth.cancel(alternate));
    assert!(auth.cancel(later));
    Ok(())
}

#[test]
fn probe_timeout_context_fence_and_insufficient_independent_samples() -> Test {
    let mut auth = probe::Authority::new(nz(60));
    let host = probe::Delegation::Host;
    let start = u64::MAX - 10;
    let ticket = check(auth.begin(host, KEY, CANDIDATE, stamp(start), PROBE))?;
    check(auth.reserve(host, ticket, CANDIDATE, nz32(1), stamp(start)))?;
    let report = completion(ticket, start, 1, Some(fraction(1, 100)));
    assert_eq!(
        check(auth.finish(&report, stamp(u64::MAX - 5)))?,
        probe::Assessment::Unknown
    );
    auth.fence();
    let t = check(auth.begin(host, KEY, CANDIDATE, stamp(start), PROBE))?;
    assert_ne!(t, ticket);
    let wrong_clock = Stamp {
        clock: Clock {
            domain: nz(99),
            ..CLOCK
        },
        ticks: 10,
    };
    auth.expire(wrong_clock);
    check(auth.reserve(host, t, CANDIDATE, nz32(2), stamp(start)))?;
    let report = completion(t, start, 2, Some(fraction(2, 4)));
    assert_eq!(auth.finish(&report, stamp(9)), Err(probe::Error::Stale));
    auth.expire(stamp(9));
    assert!(!auth.cancel(t));
    let changed = Key {
        chains: ChainDomain::Applied(nz(70)),
        ..KEY
    };
    let candidate = Key {
        chains: ChainDomain::Applied(nz(70)),
        ..CANDIDATE
    };
    assert_eq!(
        auth.begin(host, changed, candidate, stamp(100), PROBE),
        Err(probe::Error::Invalid)
    );
    auth.fence();
    let newer = check(auth.begin(host, changed, candidate, stamp(100), PROBE))?;
    assert!(!auth.cancel(t));
    check(auth.reserve(host, newer, candidate, nz32(2), stamp(101)))?;
    let report = completion(newer, 101, 2, Some(fraction(2, 4)));
    assert_eq!(
        check(auth.finish(&report, stamp(106)))?,
        probe::Assessment::Failed
    );
    Ok(())
}

#[test]
fn inferred_only_probe_never_promotes_and_epochs_are_distinct() -> Test {
    let host = probe::Delegation::Host;
    let mut auth = probe::Authority::new(nz(60));
    let t = check(auth.begin(host, KEY, CANDIDATE, stamp(1), PROBE))?;
    check(auth.reserve(host, t, CANDIDATE, nz32(4), stamp(1)))?;
    let mut report = completion(t, 1, 4, None);
    report.evidence.counts.inferred_success = Some(fraction(4, 4));
    assert_eq!(
        check(auth.finish(&report, stamp(6)))?,
        probe::Assessment::Unknown
    );
    let mut other = probe::Authority::new(nz(61));
    let new = check(other.begin(host, KEY, CANDIDATE, stamp(1), PROBE))?;
    assert_ne!(new, t);
    assert!(!other.cancel(t));
    Ok(())
}

#[test]
fn retry_chain_pooling_preserves_only_qualified_aggregate_evidence() -> Test {
    let fallback = Rate {
        index: Index::Mcs(2),
        ..RATE
    };
    let unused = Rate {
        index: Index::Mcs(7),
        ..RATE
    };
    let stages = [
        Stage {
            rate: RATE,
            tries: nz32(2),
        },
        Stage {
            rate: fallback,
            tries: nz32(3),
        },
        Stage {
            rate: RATE,
            tries: nz32(1),
        },
    ];
    // A report covers 25 original MPDUs, 19 acknowledged on the
    // final stage. Repeated rates pool attempts but never duplicate ACKs.
    let chain = check(Chain::new(
        &stages,
        Ack::Aggregate {
            mpdus: nz32(25),
            acked: 19,
        },
    ))?
    .ok_or("qualified chain")?;
    assert_eq!(check(chain.estimate_for(RATE))?, Some(fraction(19, 75)));
    assert_eq!(check(chain.estimate_for(fallback))?, Some(fraction(0, 75)));
    assert_eq!(check(chain.estimate_for(unused))?, None);
    let all = chain.collect::<Vec<_>>();
    assert_eq!(all.iter().map(|value| value.success.count).sum::<u64>(), 19);
    assert_eq!(
        all.iter()
            .map(|value| value.success.total.get())
            .sum::<u64>(),
        150
    );

    // Replacing two adjacent stages of the same rate by their combined
    // attempt count must preserve the pooled observation.
    let joined = [Stage {
        rate: RATE,
        tries: nz32(3),
    }];
    let split = [
        Stage {
            rate: RATE,
            tries: nz32(2),
        },
        Stage {
            rate: RATE,
            tries: nz32(1),
        },
    ];
    for ack in [
        Ack::Single(false),
        Ack::Single(true),
        Ack::Aggregate {
            mpdus: nz32(25),
            acked: 0,
        },
        Ack::Aggregate {
            mpdus: nz32(25),
            acked: 25,
        },
    ] {
        let a = check(Chain::new(&joined, ack))?.ok_or("joined")?;
        let b = check(Chain::new(&split, ack))?.ok_or("split")?;
        assert_eq!(check(a.estimate_for(RATE))?, check(b.estimate_for(RATE))?);
    }
    Ok(())
}

#[test]
fn retry_chain_count_boundaries_and_overflow_never_fabricate_success() -> Test {
    let stage = Stage {
        rate: RATE,
        tries: nz32(u32::MAX),
    };
    let stages = [stage, stage];
    let chain = check(Chain::new(
        &stages,
        Ack::Aggregate {
            mpdus: nz32(u32::MAX),
            acked: 0,
        },
    ))?
    .ok_or("qualified aggregate")?;
    assert_eq!(chain.estimate_for(RATE), Err(rq::Error::Overflow));
    let single = check(Chain::new(&stages, Ack::Single(true)))?.ok_or("single")?;
    assert_eq!(
        check(single.estimate_for(RATE))?,
        Some(fraction(1, 8_589_934_590))
    );
    let empty = check(Chain::new(&[], Ack::Single(true)))?.ok_or("empty chain")?;
    assert_eq!(check(empty.estimate_for(RATE))?, None);
    let bad = [Stage {
        rate: Rate {
            index: Index::Mcs(u8::MAX),
            ..RATE
        },
        ..stage
    }];
    assert!(matches!(
        Chain::new(&bad, Ack::Single(true)),
        Err(rq::Error::Invalid)
    ));
    for ack in [Ack::NotRequested, Ack::MissingAggregate] {
        assert!(check(Chain::new(&stages, ack))?.is_none());
    }
    Ok(())
}

const fn point(sequence: u64, ticks: u64, counts: Counts) -> Point {
    Point {
        key: KEY,
        source: nz(9),
        unit: Unit::Packet,
        sequence: nz(sequence),
        at: stamp(ticks),
        counts,
        uncertainty_ns: Some(2),
    }
}

#[test]
fn discrete_points_pool_actual_counts_without_inventing_coverage() -> Test {
    let count = |bytes| Counts {
        delivered_bytes: Some(bytes),
        ..Counts::default()
    };
    let first = point(1, 10, count(100));
    let mut s = check(Series::new_point(
        [Slot::default(); 2],
        &first,
        first.at,
        nz(30),
    ))?;
    let second = point(2, 10, count(200));
    check(s.observe_point(&second, second.at))?;
    assert_eq!(s.observe_point(&second, second.at), Err(Error::Stale));
    assert_eq!(
        s.observe_point(&point(3, 9, count(400)), second.at),
        Err(Error::Stale)
    );
    let snapshot = snapshot(&s, second.at)?;
    assert_eq!((snapshot.intervals, snapshot.points), (0, 2));
    let bytes = snapshot.metrics.delivered_bytes.ok_or("bytes")?;
    assert_eq!(
        (
            bytes.value,
            bytes.first_tick,
            bytes.last_tick,
            bytes.coverage_ns
        ),
        (300, 10, 10, 0)
    );
    assert!(snapshot.metrics.measured_efficiency.is_none());
    assert!(snapshot.metrics.success.is_none());

    let third = point(4, 20, count(300));
    check(s.observe_point(&third, third.at))?;
    let snap = check(s.snapshot(third.at))?.ok_or("snapshot")?;
    assert_eq!(snap.points, 2);
    assert!(snap.history_truncated);
    assert_eq!(snap.metrics.delivered_bytes.ok_or("bytes")?.value, 500);
    let snap = check(s.snapshot(stamp(41)))?.ok_or("fresh point")?;
    assert_eq!(snap.points, 1);
    assert!(!snap.history_truncated);
    assert_eq!(snap.metrics.delivered_bytes.ok_or("bytes")?.value, 300);
    assert!(check(s.snapshot(stamp(51)))?.is_none());
    Ok(())
}

#[test]
fn discrete_points_never_mix_with_interval_or_foreign_domains() -> Test {
    let first = point(1, 10, Counts::default());
    let mut s = check(Series::new_point(
        [Slot::default(); 2],
        &first,
        first.at,
        nz(30),
    ))?;
    let interval = Window {
        unit: Unit::Packet,
        ..window(10, 11, Counts::default())
    };
    assert_eq!(s.observe(&interval, interval.end), Err(Error::Domain));
    let mut intervals = series::<2>(&interval, 30)?;
    assert_eq!(
        intervals.observe_point(&point(2, 11, Counts::default()), interval.end),
        Err(Error::Domain)
    );

    let next = point(2, 11, Counts::default());
    for foreign in [
        Point {
            source: nz(123),
            ..next
        },
        Point {
            unit: Unit::Aggregate,
            ..next
        },
        Point {
            key: Key {
                chains: ChainDomain::Applied(nz(123)),
                ..KEY
            },
            ..next
        },
    ] {
        assert_eq!(s.observe_point(&foreign, next.at), Err(Error::Domain));
    }
    let foreign = Point {
        at: Stamp {
            clock: Clock {
                domain: nz(123),
                ..CLOCK
            },
            ..next.at
        },
        ..next
    };
    assert_eq!(s.observe_point(&foreign, foreign.at), Err(Error::Stale));
    assert_eq!(s.observe_point(&next, first.at), Err(Error::Stale));
    check(s.observe_point(&next, next.at))?;
    assert_eq!(snapshot(&s, next.at)?.points, 2);
    Ok(())
}

const FW: ChainDomain = ChainDomain::FirmwareManaged {
    revision: nz(7),
    tx_streams: 2,
    rx_streams: 2,
};

#[test]
fn firmware_configuration_is_not_an_applied_chain_or_host_probe_domain() -> Test {
    let firmware = Key { chains: FW, ..KEY };
    assert!(firmware.valid());
    assert_ne!(firmware, KEY);
    let incompatible = Key {
        chains: ChainDomain::FirmwareManaged {
            revision: nz(7),
            tx_streams: 1,
            rx_streams: 2,
        },
        ..KEY
    };
    assert!(!incompatible.valid()); // reported two-stream TX
    let base = firmware;
    let candidate = Key {
        chains: FW,
        ..CANDIDATE
    };
    let mut authority = probe::Authority::new(nz(1));
    assert_eq!(
        authority.begin(probe::Delegation::Host, base, candidate, stamp(100), PROBE),
        Err(probe::Error::Invalid)
    );
    let first = Point {
        key: firmware,
        ..point(1, 10, Counts::default())
    };
    let mut s = check(Series::new_point(
        [Slot::default(); 2],
        &first,
        first.at,
        nz(30),
    ))?;
    assert_eq!(
        s.observe_point(&point(2, 11, Counts::default()), stamp(11)),
        Err(Error::Domain)
    );
    Ok(())
}

#[test]
fn point_history_keeps_out_of_order_reports_in_exact_domains() -> Test {
    let count = |bytes| Counts {
        delivered_bytes: Some(bytes),
        ..Counts::default()
    };
    let one = point(1, 10, count(100));
    let two = Point {
        key: Key { chains: FW, ..KEY },
        ..point(2, 20, count(200))
    };
    let three = point(3, 30, count(300));
    let other = Point {
        source: nz(10),
        ..point(1, 20, count(400))
    };
    let mut history = check(PointHistory::new(
        [PointSlot::default(); 4],
        stamp(0),
        nz(100),
    ))?;
    for p in [&three, &one, &other, &two] {
        assert!(check(history.observe(p, stamp(35)))?);
    }
    assert_eq!(
        check(history.points(stamp(35)))?
            .map(|p| p.at.ticks)
            .collect::<Vec<_>>(),
        [10, 20, 20, 30]
    );
    assert_eq!(history.observe(&one, stamp(35)), Err(Error::Stale));
    // A replay cannot be reclassified as a different rate.
    assert_eq!(
        history.observe(
            &Point {
                key: two.key,
                ..one
            },
            stamp(35)
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        history.observe(&point(4, 25, count(500)), stamp(35)),
        Err(Error::Stale)
    );
    let snapshot =
        check(history.snapshot(&KEY, one.source, one.unit, stamp(35)))?.ok_or("snapshot")?;
    let bytes = snapshot.metrics.delivered_bytes.ok_or("bytes")?;
    assert_eq!((snapshot.points, snapshot.intervals), (2, 0));
    assert_eq!(
        (
            bytes.value,
            bytes.first_tick,
            bytes.last_tick,
            bytes.coverage_ns
        ),
        (400, 10, 30, 0)
    );
    let managed =
        check(history.snapshot(&two.key, two.source, two.unit, stamp(35)))?.ok_or("managed")?;
    assert_eq!(managed.metrics.delivered_bytes.ok_or("bytes")?.value, 200);
    let independent =
        check(history.snapshot(&KEY, other.source, other.unit, stamp(35)))?.ok_or("source")?;
    assert_eq!(
        independent.metrics.delivered_bytes.ok_or("bytes")?.value,
        400
    );
    Ok(())
}

#[test]
fn point_history_capacity_watermark_expiry_and_clock_wrap() -> Test {
    let count = |bytes| Counts {
        delivered_bytes: Some(bytes),
        ..Counts::default()
    };
    let mut history = check(PointHistory::new(
        [PointSlot::default(); 2],
        stamp(0),
        nz(30),
    ))?;
    let one = point(1, 10, count(1));
    let two = point(2, 20, count(2));
    let three = point(3, 30, count(3));
    assert!(check(history.observe(&two, stamp(30)))?);
    assert!(check(history.observe(&three, stamp(30)))?);
    assert!(!check(history.observe(&one, stamp(30)))?);
    assert_eq!(history.observe(&one, stamp(30)), Err(Error::Stale));
    let four = point(4, 40, count(4));
    assert!(check(history.observe(&four, stamp(40)))?);
    assert_eq!(history.observe(&two, stamp(40)), Err(Error::Stale));
    let snapshot =
        check(history.snapshot(&KEY, one.source, one.unit, stamp(40)))?.ok_or("snapshot")?;
    assert!(snapshot.history_truncated);
    assert_eq!(snapshot.metrics.delivered_bytes.ok_or("bytes")?.value, 7);
    let snapshot =
        check(history.snapshot(&KEY, one.source, one.unit, stamp(51)))?.ok_or("snapshot")?;
    assert!(!snapshot.history_truncated);
    assert!(check(history.snapshot(&KEY, one.source, one.unit, stamp(71)))?.is_none());

    let before = point(1, u64::MAX - 2, count(5));
    let after = point(2, 1, count(6));
    let mut wrapping = check(PointHistory::new(
        [PointSlot::default(); 2],
        stamp(u64::MAX - 5),
        nz(30),
    ))?;
    assert!(check(wrapping.observe(&after, stamp(2)))?);
    assert!(check(wrapping.observe(&before, stamp(2)))?);
    let snap =
        check(wrapping.snapshot(&KEY, before.source, before.unit, stamp(2)))?.ok_or("wrapped")?;
    let bytes = snap.metrics.delivered_bytes.ok_or("bytes")?;
    assert_eq!(
        (bytes.value, bytes.first_tick, bytes.last_tick),
        (11, u64::MAX - 2, 1)
    );
    assert!(wrapping.points(stamp(u64::MAX)).is_err());
    Ok(())
}

#[test]
fn packet_ack_fraction_is_independent_of_attempt_success_and_unknown_outcomes() -> Test {
    let count = |ack, bytes| Counts {
        packet_ack: Some(fraction(ack, 1)),
        delivered_bytes: Some(bytes),
        ..Counts::default()
    };
    let mut history = check(PointHistory::new(
        [PointSlot::default(); 4],
        stamp(0),
        nz(100),
    ))?;
    let acked = point(1, 10, count(1, 100));
    let failed = point(2, 20, count(0, 0));
    let unknown = point(3, 30, Counts::default());
    for sample in [&acked, &failed, &unknown] {
        assert!(check(history.observe(sample, stamp(30)))?);
    }
    let snap =
        check(history.snapshot(&KEY, acked.source, acked.unit, stamp(30)))?.ok_or("snapshot")?;
    assert_eq!(snap.points, 3);
    assert_eq!(snap.metrics.packet_ack.ok_or("ACK")?.value, fraction(1, 2));
    assert_eq!(snap.metrics.delivered_bytes.ok_or("bytes")?.value, 100);
    assert!(snap.metrics.success.is_none());
    assert!(snap.metrics.attempted_bytes.is_none());
    assert!(snap.metrics.retry.is_none());
    assert!(snap.metrics.measured_efficiency.is_none());

    let aggregate = Point {
        unit: Unit::Aggregate,
        ..point(4, 40, count(1, 100))
    };
    assert_eq!(history.observe(&aggregate, stamp(40)), Err(Error::Invalid));
    let bad = point(4, 40, count(0, 100));
    assert_eq!(history.observe(&bad, stamp(40)), Err(Error::Invalid));
    let many = point(
        4,
        40,
        Counts {
            packet_ack: Some(fraction(1, 2)),
            ..Counts::default()
        },
    );
    assert_eq!(history.observe(&many, stamp(40)), Err(Error::Invalid));
    Ok(())
}

#[test]
fn latest_history_projection_orders_equal_ticks_only_within_original_sources() -> Test {
    let a = point(1, 10, Counts::default());
    let rate_b = Rate {
        index: Index::Mcs(3),
        ..RATE
    };
    let b = Point {
        key: Key {
            rate: rate_b,
            ..a.key
        },
        ..point(2, 10, Counts::default())
    };
    let other = Point {
        source: nz(10),
        ..a
    };
    let mut history = check(PointHistory::new(
        [PointSlot::default(); 5],
        stamp(0),
        nz(100),
    ))?;
    let rate = |p: &Point| Some(p.key.rate);
    assert_eq!(check(history.latest(stamp(10), rate))?, None);
    // Reversed terminal delivery does not reverse original report order.
    check(history.observe(&b, stamp(10)))?;
    check(history.observe(&a, stamp(10)))?;
    assert_eq!(check(history.latest(stamp(10), rate))?, Some(rate_b));
    check(history.observe(&other, stamp(10)))?;
    assert_eq!(check(history.latest(stamp(10), rate))?, None);
    let agreeing = Point {
        sequence: nz(2),
        key: b.key,
        ..other
    };
    check(history.observe(&agreeing, stamp(10)))?;
    assert_eq!(check(history.latest(stamp(10), rate))?, Some(rate_b));
    let later = Point {
        at: stamp(11),
        sequence: nz(3),
        ..a
    };
    check(history.observe(&later, stamp(11)))?;
    assert_eq!(check(history.latest(stamp(11), rate))?, Some(RATE));
    assert_eq!(history.latest(stamp(10), rate), Err(Error::Stale));
    assert_eq!(check(history.latest(stamp(112), rate))?, None);
    Ok(())
}

#[test]
fn latest_history_projection_cannot_ignore_capacity_loss_at_the_selected_tick() -> Test {
    let a = point(1, 10, Counts::default());
    let other = Point {
        key: Key {
            rate: Rate {
                index: Index::Mcs(3),
                ..RATE
            },
            ..a.key
        },
        source: nz(10),
        ..a
    };
    let mut history = check(PointHistory::new(
        [PointSlot::default(); 1],
        stamp(0),
        nz(100),
    ))?;
    let rate = |p: &Point| Some(p.key.rate);
    assert!(check(history.observe(&a, stamp(10)))?);
    assert!(!check(history.observe(&other, stamp(10)))?);
    assert_eq!(check(history.latest(stamp(10), rate))?, None);
    let later = point(2, 11, Counts::default());
    assert!(check(history.observe(&later, stamp(11)))?);
    assert_eq!(check(history.latest(stamp(11), rate))?, Some(RATE));
    // Query a domain whose latest sample could have been evicted.
    assert_eq!(
        check(history.latest(stamp(11), |p| (p.source == nz(10)).then_some(p.key.rate)))?,
        None
    );
    history.clear();
    assert_eq!(check(history.latest(stamp(11), rate))?, None);
    Ok(())
}
