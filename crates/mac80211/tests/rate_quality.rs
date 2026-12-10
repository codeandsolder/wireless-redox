// SPDX-License-Identifier: GPL-2.0-only
use core::num::{NonZeroU8, NonZeroU32, NonZeroU64};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    rate_quality::*,
    telemetry::{Clock, Scope, Stamp, Unit},
    tx_scheduler::{Ac, Priority},
};

const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(n) => n,
        None => NonZeroU64::MIN,
    }
}

const fn clock() -> Clock {
    Clock {
        domain: nz(1),
        hz: nz(1_000_000_000),
    }
}

const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: clock(),
        ticks,
    }
}

const fn identity(tid: Tid) -> Identity {
    Identity {
        scope: Scope {
            device: nz(1),
            radio: nz(2),
            interface: Some(nz(3)),
            link: Some(nz(4)),
            peer: Some(nz(5)),
        },
        priority: Priority {
            tid,
            ac: Ac::BestEffort,
        },
        association: nz(6),
        channel: nz(7),
        chains: nz(8),
        sounding: nz(9),
    }
}

const fn source() -> Source {
    Source {
        producer: nz(1),
        unit: Unit::Packet,
    }
}

const fn key(mcs: u8, streams: u8) -> Key {
    Key {
        rate: Rate {
            mode: Mode::He(mcs),
            format: Field::Measured(Format::Su),
            nss: Field::Measured(match NonZeroU8::new(streams) {
                Some(n) => n,
                None => NonZeroU8::MIN,
            }),
            guard: Field::Measured(Guard::Ns800),
            allocation: Field::Measured(Allocation::Full(Width::Mhz80)),
            coding: Field::Measured(Coding::Ldpc),
            beamformed: Field::Measured(false),
            stbc: Field::Measured(false),
            dcm: Field::Measured(false),
        },
        size: SizeClass::Bounded {
            min: NonZeroU32::MIN.saturating_add(999),
            max: NonZeroU32::MIN.saturating_add(1499),
        },
    }
}

const fn measured(lower: u64, upper: u64) -> Duration {
    Duration::Measured {
        lower: nz(lower),
        upper: nz(upper),
    }
}

const fn sample(key: Key) -> Sample {
    Sample {
        key,
        attribution: Attribution::Exact,
        counts: Counts {
            attempts: Some(12),
            failed_attempts: Some(2),
            retries: Some(2),
            attempted_bytes: Some(14_400),
            delivered_bytes: Some(12_000),
            msdus: Some(10),
            acked: Some(10),
            no_ack: Some(0),
            filtered: Some(0),
            aborted: Some(0),
            rts_failed: Some(0),
            unknown: Some(0),
        },
        airtime: Some(measured(900_000, 1_000_000)),
        service: Some(measured(1_800_000, 2_000_000)),
    }
}

const fn window(
    id: Identity,
    sequence: u64,
    start: u64,
    end: u64,
    samples: &[Sample],
) -> Window<'_> {
    Window {
        source: source(),
        identity: id,
        sequence: nz(sequence),
        start: stamp(start),
        end: stamp(end),
        samples,
    }
}

#[test]
fn phy_reports_preserve_unknowns_and_validate_geometry() {
    let full = key(11, 2).rate;
    assert!(full.probe_eligible());
    for guard in [Field::Unknown, Field::Inferred(Guard::Ns800)] {
        let partial = Rate { guard, ..full };
        assert_eq!(partial.validate(), Ok(()));
        assert!(!partial.probe_eligible());
        assert_ne!(partial, full);
    }
    assert_eq!(
        Rate {
            mode: Mode::He(12),
            ..full
        }
        .validate(),
        Err(Error::Invalid)
    );
    assert_eq!(
        Rate {
            mode: Mode::Ht(7),
            ..full
        }
        .validate(),
        Err(Error::Invalid)
    );
    let ru = Allocation::Ru {
        width: Width::Mhz80,
        shape: Ru::R996,
        position: Field::Measured(0),
    };
    assert_eq!(
        Rate {
            allocation: Field::Measured(ru),
            ..full
        }
        .validate(),
        Err(Error::Invalid)
    );
    let mu = Rate {
        format: Field::Measured(Format::DlOfdma),
        allocation: Field::Measured(ru),
        ..full
    };
    assert!(mu.probe_eligible());
    let partial = Rate {
        allocation: Field::Measured(Allocation::Ru {
            width: Width::Mhz80,
            shape: Ru::R996,
            position: Field::Unknown,
        }),
        ..mu
    };
    assert!(!partial.probe_eligible());
    let oversized = Allocation::Ru {
        width: Width::Mhz80,
        shape: Ru::R4x996,
        position: Field::Measured(0),
    };
    assert_eq!(
        Rate {
            allocation: Field::Measured(oversized),
            ..mu
        }
        .validate(),
        Err(Error::Invalid)
    );
}

#[test]
fn uncertainty_and_independent_denominators() {
    let id = identity(Tid::new(0).unwrap());
    let rate = key(7, 2);
    let mut slots = [Slot::default(); 4];
    let mut history = History::new(id, source(), clock(), &mut slots).unwrap();
    let first = sample(rate);
    history
        .ingest(window(id, 1, 0, 2_000_000, &[first]))
        .unwrap();
    let second = Sample {
        counts: Counts {
            attempts: Some(100),
            failed_attempts: None,
            retries: Some(20),
            delivered_bytes: None,
            ..Counts::default()
        },
        airtime: Some(measured(1_000_000, 1_000_000)),
        service: None,
        ..first
    };
    history
        .ingest(window(id, 2, 2_000_000, 4_000_000, &[second]))
        .unwrap();
    let estimate = history.estimate(rate, stamp(4_000_000), 5_000_000).unwrap();
    let per = estimate.per.unwrap();
    assert_eq!(
        (per.lower, per.upper, per.denominator, per.windows),
        (166, 167, 12, 1)
    );
    let retry = estimate.retry.unwrap();
    assert_eq!(
        (retry.lower, retry.upper, retry.denominator),
        (196, 197, 112)
    );
    let airtime = estimate.airtime_bps.unwrap();
    assert_eq!(
        (airtime.lower, airtime.upper, airtime.windows),
        (96_000_000, 106_666_667, 1)
    );
    assert_eq!(estimate.payload_efficiency.unwrap().lower, 833);
    assert_eq!(estimate.service_bps.unwrap().lower, 48_000_000);
    assert_eq!(history.samples().count(), 2);
}

#[test]
fn aggregate_ack_counts_are_not_payload_delivery() {
    let id = identity(Tid::new(0).unwrap());
    let rate = key(4, 1);
    let aggregate = Source {
        unit: Unit::Aggregate,
        ..source()
    };
    let mut slots = [Slot::default(); 3];
    let mut history = History::new(id, aggregate, clock(), &mut slots).unwrap();
    let report = Sample {
        counts: Counts {
            attempts: Some(64),
            failed_attempts: Some(10),
            acked: Some(54),
            no_ack: Some(10),
            attempted_bytes: Some(90_000),
            ..Counts::default()
        },
        service: None,
        ..sample(rate)
    };
    let original = [report];
    let w = window(id, 1, 0, 2_000_000, &original);
    assert_eq!(history.ingest(w), Err(Error::Stale));
    history
        .ingest(Window {
            source: aggregate,
            ..w
        })
        .unwrap();
    let estimate = history.estimate(rate, stamp(2_000_000), 1).unwrap();
    assert_eq!(estimate.airtime_bps, None);
    assert_eq!(estimate.payload_efficiency, None);
    assert_eq!(estimate.per.unwrap().upper, 157);
    assert_eq!(history.samples().next().unwrap().1.counts.acked, Some(54));
}

#[test]
fn mixed_size_and_final_rate_attribution_are_not_merged() {
    let id = identity(Tid::new(0).unwrap());
    let rate = key(4, 1);
    let mixed = Key {
        size: SizeClass::Mixed,
        ..rate
    };
    let mut slots = [Slot::default(); 4];
    let mut history = History::new(id, source(), clock(), &mut slots).unwrap();
    history
        .ingest(window(id, 1, 0, 2_000_000, &[sample(rate), sample(mixed)]))
        .unwrap();
    let invalid = Sample {
        attribution: Attribution::FinalOnly,
        ..sample(rate)
    };
    assert_eq!(
        history.ingest(window(id, 2, 2_000_000, 4_000_000, &[invalid])),
        Err(Error::Invalid)
    );
    let final_only = Sample {
        attribution: Attribution::FinalOnly,
        counts: Counts {
            acked: Some(1),
            delivered_bytes: Some(1200),
            ..Counts::default()
        },
        airtime: None,
        service: None,
        ..sample(rate)
    };
    history
        .ingest(window(id, 2, 2_000_000, 4_000_000, &[final_only]))
        .unwrap();
    assert_eq!(
        history
            .estimate(rate, stamp(4_000_000), 1)
            .unwrap()
            .airtime_bps,
        None
    );
    assert_eq!(
        history
            .estimate(mixed, stamp(4_000_000), 2_000_000)
            .unwrap()
            .windows,
        1
    );
}

#[test]
fn wrap_stale_generation_and_transactional_validation() {
    let id = identity(Tid::new(0).unwrap());
    let rate = key(3, 1);
    let mut slots = [Slot::default(); 2];
    let mut history = History::new(id, source(), clock(), &mut slots).unwrap();
    let first = [sample(rate)];
    let w = window(id, 1, u64::MAX - 2_000_000, 0, &first);
    history.ingest(w).unwrap();
    assert_eq!(history.ingest(w), Err(Error::Stale));
    assert_eq!(
        history.ingest(window(id, 2, u64::MAX, 2_000_000, &first)),
        Err(Error::Stale)
    );
    let duplicate = [sample(rate), sample(rate)];
    assert_eq!(
        history.ingest(window(id, 2, 0, 2_000_000, &duplicate)),
        Err(Error::Invalid)
    );
    let invalid = Sample {
        counts: Counts {
            retries: Some(13),
            ..sample(rate).counts
        },
        ..sample(rate)
    };
    assert_eq!(
        history.ingest(window(id, 2, 0, 2_000_000, &[invalid])),
        Err(Error::Invalid)
    );
    let next = window(id, 2, 0, 2_000_000, &first);
    for changed in [
        Identity {
            channel: nz(17),
            ..id
        },
        Identity {
            chains: nz(18),
            ..id
        },
        Identity {
            sounding: nz(19),
            ..id
        },
        Identity {
            association: nz(20),
            ..id
        },
        Identity {
            scope: Scope {
                link: Some(nz(33)),
                ..id.scope
            },
            ..id
        },
        Identity {
            scope: Scope {
                peer: Some(nz(44)),
                ..id.scope
            },
            ..id
        },
    ] {
        assert_eq!(
            history.ingest(Window {
                identity: changed,
                ..next
            }),
            Err(Error::Stale)
        );
    }
    assert_eq!(history.samples().count(), 1);
    history.ingest(next).unwrap();
    history
        .ingest(window(id, 3, 2_000_000, 4_000_000, &first))
        .unwrap();
    assert_eq!(
        history
            .estimate(rate, stamp(4_000_001), 4_000_000)
            .unwrap()
            .windows,
        2
    );
    assert_eq!(
        history.estimate(rate, stamp(6_000_000), 1),
        Err(Error::Unmeasured)
    );
    assert_eq!(
        history.estimate(rate, stamp(3_000_000), 5_000_000),
        Err(Error::Clock)
    );
}

const fn limits() -> ProbeLimits {
    ProbeLimits {
        same: Budget {
            msdus: nz(10),
            bytes: nz(20_000),
            airtime_ns: nz(2_000_000),
        },
        alternate: Budget {
            msdus: nz(20),
            bytes: nz(30_000),
            airtime_ns: nz(3_000_000),
        },
        min_windows: 1,
        min_attempts: nz(10),
        max_per: 200,
        gain: 100,
        max_age_ns: 10_000_000,
        max_trial_ns: nz(3_000_000),
        cooldown_ns: 1_000_000,
    }
}

#[test]
fn bounded_probe_needs_matched_measured_completion() {
    let id = identity(Tid::new(0).unwrap());
    let reference = key(3, 1);
    let candidate = Candidate {
        identity: id,
        key: key(5, 2),
    };
    let mut slots = [Slot::default(); 4];
    let mut history = History::new(id, source(), clock(), &mut slots).unwrap();
    history
        .ingest(window(id, 1, 0, 2_000_000, &[sample(reference)]))
        .unwrap();
    let mut probe = Probe::new(nz(1));
    assert_eq!(
        probe.begin(
            &history,
            Control::Firmware,
            reference,
            candidate,
            stamp(2_000_000),
            &limits()
        ),
        Err(Error::Unqualified)
    );
    let trial = probe
        .begin(
            &history,
            Control::Host,
            reference,
            candidate,
            stamp(2_000_000),
            &limits(),
        )
        .unwrap();
    assert_eq!(trial.class, ProbeClass::AlternateNss);
    assert_eq!(trial.budget, limits().alternate);
    assert!(probe.live(&trial, id, Control::Host, stamp(2_000_000)));
    assert!(!probe.live(&trial, id, Control::Firmware, stamp(2_000_000)));
    assert!(!probe.live(&trial, id, Control::Host, stamp(5_000_000)));
    let improved = Sample {
        airtime: Some(measured(400_000, 500_000)),
        service: None,
        ..sample(candidate.key)
    };
    let report = [improved];
    let w = window(id, 2, 2_000_000, 3_000_000, &report);
    assert_eq!(
        probe.complete(
            &Trial {
                serial: nz(99),
                ..trial
            },
            id,
            Control::Host,
            stamp(3_000_000),
            Some(w)
        ),
        Err(Error::Stale)
    );
    assert_eq!(
        probe.begin(
            &history,
            Control::Host,
            reference,
            candidate,
            stamp(3_000_000),
            &limits()
        ),
        Err(Error::Busy)
    );
    assert_eq!(
        probe.complete(&trial, id, Control::Host, stamp(3_000_000), Some(w)),
        Ok(Decision::Prefer)
    );
    assert_eq!(
        probe.begin(
            &history,
            Control::Host,
            reference,
            candidate,
            stamp(3_000_001),
            &limits()
        ),
        Err(Error::Busy)
    );
}

#[test]
fn same_nss_probe_rejects_mismatched_rate() {
    let id = identity(Tid::new(0).unwrap());
    let reference = key(3, 1);
    let mut slots = [Slot::default(); 4];
    let mut history = History::new(id, source(), clock(), &mut slots).unwrap();
    history
        .ingest(window(id, 1, 0, 2_000_000, &[sample(reference)]))
        .unwrap();
    let mut probe = Probe::new(nz(1));
    let same = Candidate {
        identity: id,
        key: key(6, 1),
    };
    let trial = probe
        .begin(
            &history,
            Control::Host,
            reference,
            same,
            stamp(4_000_000),
            &limits(),
        )
        .unwrap();
    assert_eq!(trial.class, ProbeClass::SameNss);
    assert_eq!(trial.budget, limits().same);
    let mismatch = [Sample {
        airtime: Some(measured(400_000, 500_000)),
        service: None,
        ..sample(key(5, 2))
    }];
    assert_eq!(
        probe.complete(
            &trial,
            id,
            Control::Host,
            stamp(5_000_000),
            Some(window(id, 3, 4_000_000, 5_000_000, &mismatch))
        ),
        Ok(Decision::Unmeasured)
    );
}

#[test]
fn probe_rejects_inferred_and_partial_baseline() {
    let id = identity(Tid::new(0).unwrap());
    let reference = key(3, 1);
    let candidate = Candidate {
        identity: id,
        key: key(6, 1),
    };
    let mut slots = [Slot::default(); 4];
    let mut history = History::new(id, source(), clock(), &mut slots).unwrap();
    let first = Sample {
        airtime: Some(Duration::Inferred {
            lower: nz(1000),
            upper: nz(2000),
        }),
        ..sample(reference)
    };
    history
        .ingest(window(id, 1, 0, 2_000_000, &[first]))
        .unwrap();
    let second = Sample {
        attribution: Attribution::Slice,
        service: None,
        ..sample(reference)
    };
    history
        .ingest(window(id, 2, 2_000_000, 4_000_000, &[second]))
        .unwrap();
    let estimate = history
        .estimate(reference, stamp(4_000_000), 10_000_000)
        .unwrap();
    assert!(estimate.airtime_bps.is_some());
    assert!(estimate.inferred_airtime_bps.is_some());
    let mut probe = Probe::new(nz(1));
    assert_eq!(
        probe.begin(
            &history,
            Control::Host,
            reference,
            candidate,
            stamp(4_000_000),
            &limits()
        ),
        Err(Error::Unmeasured)
    );
}
