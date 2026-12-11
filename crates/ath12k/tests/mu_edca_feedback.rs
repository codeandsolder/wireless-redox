// SPDX-License-Identifier: GPL-2.0-only

use core::{
    fmt::Debug,
    num::{NonZeroU8, NonZeroU64},
};
use wireless_ath12k::{
    htc::{Endpoint, Service},
    mu_edca_feedback::{
        Binding, Candidate, Error, Feedback, Observation, Origin, Owner, Source, Values,
    },
    transport::{BootIdentity, Radio, VifTarget},
    vdev::{Phase, Snapshot, State},
    wmi_vdev::Kind,
};
use wireless_mac80211::{
    mu_edca::{self, Identity, Outcome, Parameters, Record, ap, station::Legacy},
    telemetry::{Clock, Scope, Stamp},
    tx_scheduler::Ac,
};

type Test<T = ()> = Result<T, String>;

fn checked<T, E: Debug>(result: Result<T, E>) -> Test<T> {
    result.map_err(|error| format!("{error:?}"))
}

const fn nz(n: u64) -> NonZeroU64 {
    match NonZeroU64::new(n) {
        Some(n) => n,
        None => unreachable!(),
    }
}

const fn timer(n: u8) -> NonZeroU8 {
    match NonZeroU8::new(n) {
        Some(n) => n,
        None => unreachable!(),
    }
}

const fn at(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: nz(100),
            hz: nz(1_000_000),
        },
        ticks,
    }
}

const RADIO: Radio = Radio {
    boot: BootIdentity {
        device: nz(1),
        generation: nz(2),
    },
    firmware_pdev: 2,
};
const BINDING: Binding = Binding {
    vif: VifTarget {
        radio: RADIO,
        vdev: 9,
        incarnation: nz(3),
    },
    identity: Identity {
        scope: Scope {
            device: nz(4),
            radio: nz(5),
            interface: Some(nz(6)),
            link: Some(nz(7)),
            peer: None,
        },
        epoch: nz(8),
    },
};
const AGE: NonZeroU64 = nz(100_000);

// Independently recovered stock/WBE WMI fixed event. Values in BE/BK/VI/VO
// order, deliberately different in every AC and array.
const EVENT: [u8; 76] = [
    0x1e, 0xd0, 0x01, 0xa5, // WMI event 0x1d01e, unrelated high byte
    0x44, 0, 0x2a, 0x03, // tag 0x32a, 68 bytes
    2, 0, 0, 0, // pdev
    7, 0, 0, 0, 11, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, // AIFSN
    4, 0, 0, 0, 5, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0, // ECWmin
    8, 0, 0, 0, 10, 0, 0, 0, 6, 0, 0, 0, 4, 0, 0, 0, // ECWmax
    13, 0, 0, 0, 21, 0, 0, 0, 34, 0, 0, 0, 255, 0, 0, 0, // timers
];

fn config() -> Test<ap::Config> {
    let legacy = checked(Legacy::new(1, 2, 6, 37, true))?;
    let records = [
        checked(Record::new(2, 2, 4, true, timer(8)))?,
        checked(Record::new(3, 3, 6, false, timer(8)))?,
        checked(Record::new(4, 4, 8, true, timer(8)))?,
        checked(Record::new(5, 5, 10, false, timer(8)))?,
    ];
    Ok(ap::Config {
        local: [legacy; 4],
        qos_flags: 0xb0,
        mu: Some(records),
    })
}

fn observation(serial: u64, ticks: u64, base: Option<u64>) -> Test<Observation> {
    Ok(Observation {
        ingress: RADIO,
        binding: BINDING,
        base,
        serial: nz(serial),
        at: at(ticks),
        feedback: checked(Feedback::decode(&EVENT))?,
    })
}

fn initial(owner: &mut Owner) -> Test<ap::Publication> {
    let publication = checked(owner.begin(observation(1, 1, None)?, at(2), AGE))?
        .ok_or("initial publication required")?;
    checked(owner.validate(publication, at(3)))?;
    checked(owner.finish(publication, Outcome::Applied, at(4)))?;
    Ok(publication)
}

#[test]
fn exact_firmware_fields_and_ac_order() -> Test {
    let event = checked(Feedback::decode(&EVENT))?;
    assert_eq!(event.pdev(), 2);
    for (ac, aifsn, min, max, duration) in [
        (Ac::Voice, 0, 2, 4, 255),
        (Ac::Video, 2, 3, 6, 34),
        (Ac::BestEffort, 7, 4, 8, 13),
        (Ac::Background, 11, 5, 10, 21),
    ] {
        assert_eq!(
            event.value(ac),
            Values {
                aifsn,
                ecw_min: min,
                ecw_max: max,
                timer: timer(duration),
            }
        );
    }
    let mut extended = EVENT.to_vec();
    extended.extend([4, 0, 0xff, 0xff, 0x12, 0x34, 0x56, 0x78]);
    assert_eq!(Feedback::decode(&extended), Ok(event));
    Ok(())
}

#[test]
fn malformed_fixed_records_and_unrepresentable_parameters_are_rejected() {
    for len in 0..EVENT.len() {
        assert!(Feedback::decode(&EVENT[..len]).is_err());
    }
    let mut wrong = EVENT;
    wrong[0] = 0x1f;
    assert_eq!(Feedback::decode(&wrong), Err(Error::Message));
    wrong = EVENT;
    wrong[6] ^= 1;
    assert_eq!(Feedback::decode(&wrong), Err(Error::Fixed));
    let mut duplicate = EVENT.to_vec();
    duplicate.extend_from_slice(&EVENT[4..]);
    assert_eq!(Feedback::decode(&duplicate), Err(Error::Fixed));
    let mut extended = EVENT.to_vec();
    extended[4] = 72;
    extended.extend([0; 4]);
    assert_eq!(Feedback::decode(&extended), Err(Error::Fixed));
    // Invalid last AC must reject the entire report, not publish 3 ACs.
    for (offset, value) in [
        (24, 1_u32),
        (24, 16),
        (40, 16),
        (56, 1),
        (72, 0),
        (72, 256),
        (72, 0x100_00ff),
    ] {
        let mut bytes = EVENT;
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        assert_eq!(Feedback::decode(&bytes), Err(Error::Parameter));
    }
}

#[test]
fn publication_is_atomic_and_preserves_local_policy() -> Test {
    let config = config()?;
    let mut owner = checked(Owner::new(BINDING, config, at(0)))?;
    let publication =
        checked(owner.begin(observation(1, 1, None)?, at(2), AGE))?.ok_or("initial publication")?;
    assert_eq!(publication.local, config.local);
    assert_eq!(owner.config(), config);
    assert_eq!(owner.confirmed(), None);
    let params = publication.advertised.ok_or("advertised parameters")?;
    // Complete extension payload, including local ACM bits and QoS flags.
    assert_eq!(
        params.payload(),
        [
            0xb0, 0x17, 0x84, 13, 0x2b, 0xa5, 21, 0x42, 0x63, 34, 0x70, 0x42, 255
        ]
    );
    assert_eq!(params.record(Ac::Voice).duration_ns(), 2_088_960_000);
    let wrong = ap::Publication {
        generation: publication.generation + 1,
        ..publication
    };
    assert_eq!(
        owner.finish(wrong, Outcome::Applied, at(3)),
        Err(Error::Stale)
    );
    checked(owner.validate(publication, at(3)))?;
    checked(owner.finish(publication, Outcome::Applied, at(4)))?;
    assert_eq!(owner.confirmed(), Some((publication, at(4))));
    assert_eq!(owner.config().local, config.local);
    assert_eq!(owner.config().mu, Some(params.records()));
    Ok(())
}

#[test]
fn identical_feedback_is_a_noop_and_consumes_its_original_serial() -> Test {
    let mut owner = checked(Owner::new(BINDING, config()?, at(0)))?;
    let first = initial(&mut owner)?;
    let base = Some(first.generation);
    let same = observation(2, 5, base)?;
    assert_eq!(owner.begin(same, at(6), AGE), Ok(None));
    assert_eq!(owner.confirmed(), Some((first, at(4))));
    assert_eq!(owner.begin(same, at(7), AGE), Err(Error::Stale));
    let mut different = EVENT;
    different[60] = 14; // BE timer
    let report = Observation {
        feedback: checked(Feedback::decode(&different))?,
        ..observation(3, 8, base)?
    };
    let next = checked(owner.begin(report, at(9), AGE))?.ok_or("changed publication")?;
    assert_eq!(next.generation, first.generation + 1);
    let parameters = next.advertised.ok_or("parameters")?;
    assert_eq!(parameters.count(), 1);
    assert_eq!(parameters.record(Ac::BestEffort).timer(), timer(14));
    assert_eq!(owner.confirmed(), None);
    assert_eq!(owner.config().mu, first.advertised.map(Parameters::records));
    checked(owner.finish(next, Outcome::Applied, at(10)))?;
    assert_eq!(owner.confirmed(), Some((next, at(10))));
    assert_eq!(
        owner.begin(observation(4, 11, base)?, at(12), AGE),
        Err(Error::Stale)
    );
    Ok(())
}

#[test]
fn radio_link_epoch_generation_and_time_are_all_required() -> Test {
    let mut owner = checked(Owner::new(BINDING, config()?, at(0)))?;
    let first = initial(&mut owner)?;
    let good = observation(2, 10, Some(first.generation))?;
    let old_radio = Radio {
        boot: BootIdentity {
            generation: nz(99),
            ..RADIO.boot
        },
        ..RADIO
    };
    let old_vif = VifTarget {
        incarnation: nz(99),
        ..BINDING.vif
    };
    let old_identity = Identity {
        epoch: nz(99),
        ..BINDING.identity
    };
    let wrong_link = Identity {
        scope: Scope {
            link: Some(nz(99)),
            ..BINDING.identity.scope
        },
        ..BINDING.identity
    };
    let mut other_radio = EVENT;
    other_radio[8] = 3;
    let bad = [
        Observation {
            ingress: old_radio,
            ..good
        },
        Observation {
            binding: Binding {
                vif: old_vif,
                ..BINDING
            },
            ..good
        },
        Observation {
            binding: Binding {
                identity: old_identity,
                ..BINDING
            },
            ..good
        },
        Observation {
            binding: Binding {
                identity: wrong_link,
                ..BINDING
            },
            ..good
        },
        Observation {
            feedback: checked(Feedback::decode(&other_radio))?,
            ..good
        },
        Observation { base: None, ..good },
    ];
    for report in bad {
        assert_eq!(owner.begin(report, at(11), AGE), Err(Error::Stale));
        assert_eq!(owner.confirmed(), Some((first, at(4))));
    }
    assert_eq!(owner.begin(good, at(9), AGE), Err(Error::Clock));
    assert_eq!(owner.begin(good, at(111), AGE), Err(Error::Stale));
    assert_eq!(
        owner.begin(Observation { at: at(3), ..good }, at(11), AGE),
        Err(Error::Clock)
    );
    assert_eq!(
        owner.begin(
            Observation {
                at: Stamp {
                    clock: Clock {
                        domain: nz(101),
                        ..good.at.clock
                    },
                    ..good.at
                },
                ..good
            },
            at(11),
            AGE
        ),
        Err(Error::Clock)
    );
    assert_eq!(owner.begin(good, at(11), AGE), Ok(None));
    Ok(())
}

#[test]
fn rejected_and_unknown_transactions_have_distinct_recovery() -> Test {
    let mut owner = checked(Owner::new(BINDING, config()?, at(0)))?;
    let first = initial(&mut owner)?;
    let base = Some(first.generation);
    let mut changed = EVENT;
    changed[64] = 22;
    let feedback = checked(Feedback::decode(&changed))?;
    let report = Observation {
        feedback,
        ..observation(2, 5, base)?
    };
    let next = checked(owner.begin(report, at(6), AGE))?.ok_or("change")?;
    assert!(owner.begin(observation(3, 7, base)?, at(8), AGE).is_err());
    checked(owner.finish(next, Outcome::Rejected, at(9)))?;
    assert_eq!(owner.confirmed(), Some((first, at(4))));
    assert_eq!(owner.begin(report, at(10), AGE), Err(Error::Stale));
    let report = Observation {
        feedback,
        ..observation(3, 10, base)?
    };
    let next = checked(owner.begin(report, at(11), AGE))?.ok_or("fresh change")?;
    assert_eq!(next.advertised.ok_or("params")?.count(), 1);
    checked(owner.finish(next, Outcome::Unknown, at(12)))?;
    assert_eq!(owner.confirmed(), None);
    assert!(owner.begin(observation(4, 13, base)?, at(14), AGE).is_err());
    owner.close();
    owner.fenced();
    assert!(owner.begin(observation(5, 15, None)?, at(16), AGE).is_err());
    Ok(())
}

#[test]
fn disabled_and_non_ap_policy_cannot_be_enabled_by_feedback() -> Test {
    let config = config()?;
    assert!(matches!(
        Owner::new(BINDING, ap::Config { mu: None, ..config }, at(0)),
        Err(Error::Disabled)
    ));
    let binding = Binding {
        identity: Identity {
            scope: Scope {
                peer: Some(nz(88)),
                ..BINDING.identity.scope
            },
            ..BINDING.identity
        },
        ..BINDING
    };
    assert!(matches!(
        Owner::new(binding, config, at(0)),
        Err(Error::Shared(mu_edca::Error::Invalid))
    ));
    Ok(())
}

#[test]
fn independent_initial_baseline_and_exact_fanout_to_two_links() -> Test {
    let config = config()?;
    let second_binding = Binding {
        vif: VifTarget {
            vdev: 10,
            incarnation: nz(90),
            ..BINDING.vif
        },
        identity: Identity {
            epoch: nz(91),
            scope: Scope {
                link: Some(nz(92)),
                ..BINDING.identity.scope
            },
        },
    };
    let mut first = checked(Owner::new(BINDING, config, at(0)))?;
    let mut second = checked(Owner::new(second_binding, config, at(0)))?;
    let baseline = checked(first.begin_initial(at(1)))?;
    checked(first.finish(baseline, Outcome::Applied, at(2)))?;
    let other_baseline = checked(second.begin_initial(at(3)))?;
    checked(second.finish(other_baseline, Outcome::Applied, at(4)))?;
    let report = observation(1, 5, Some(baseline.generation))?;
    assert_eq!(second.begin(report, at(6), AGE), Err(Error::Stale));
    let first_update = checked(first.begin(report, at(6), AGE))?.ok_or("first link update")?;
    let second_update = checked(second.begin(
        Observation {
            binding: second_binding,
            base: Some(other_baseline.generation),
            ..report
        },
        at(6),
        AGE,
    ))?
    .ok_or("second link update")?;
    assert_eq!(first_update.advertised, second_update.advertised);
    assert_eq!(first_update.advertised.map(Parameters::count), Some(1));
    assert_eq!(first_update.identity, BINDING.identity);
    assert_eq!(second_update.identity, second_binding.identity);
    assert_eq!(
        second.finish(first_update, Outcome::Applied, at(7)),
        Err(Error::Stale)
    );
    checked(first.finish(first_update, Outcome::Applied, at(7)))?;
    checked(second.finish(second_update, Outcome::Rejected, at(7)))?;
    assert_eq!(first.confirmed(), Some((first_update, at(7))));
    assert_eq!(second.confirmed(), Some((other_baseline, at(4))));
    Ok(())
}

fn snapshot(binding: Binding) -> Snapshot {
    Snapshot {
        target: binding.vif,
        state: State {
            phase: Phase::Up,
            busy: false,
        },
        kind: Some(Kind::Ap),
        address: [2, 1, 2, 3, 4, 5],
        mld: None,
        bssid: Some([2, 1, 2, 3, 4, 5]),
        parameters: wireless_ath12k::vdev::Parameters::default(),
        awaiting: None,
    }
}

fn origin(ticks: u64) -> Test<Origin> {
    Ok(Origin {
        boot: RADIO.boot,
        endpoint: Endpoint::new(1).ok_or("endpoint")?,
        service: Service::WMI,
        at: at(ticks),
    })
}

fn capture_initial_cohort(
    source: &mut Source,
    first: &Owner,
    second: &Owner,
    live_first: Snapshot,
    live_second: Snapshot,
    deliveries: &mut Vec<Observation>,
) -> Test {
    assert!(checked(source.capture(
        origin(3)?,
        &EVENT,
        [
            Candidate {
                owner: first,
                vif: &live_first
            },
            Candidate {
                owner: second,
                vif: &live_second
            },
            Candidate {
                owner: first,
                vif: &live_second
            },
            Candidate {
                owner: second,
                vif: &Snapshot {
                    kind: Some(Kind::Station),
                    ..live_second
                }
            },
            Candidate {
                owner: first,
                vif: &Snapshot {
                    state: State {
                        phase: Phase::Started,
                        busy: false
                    },
                    ..live_first
                }
            },
            Candidate {
                owner: second,
                vif: &Snapshot {
                    state: State {
                        phase: Phase::Up,
                        busy: true
                    },
                    ..live_second
                }
            },
        ],
        |report| deliveries.push(report),
    ))?);
    Ok(())
}

#[test]
fn original_radio_event_fanout_freezes_each_link_generation() -> Test {
    let second_binding = Binding {
        vif: VifTarget {
            vdev: 10,
            incarnation: nz(90),
            ..BINDING.vif
        },
        identity: Identity {
            epoch: nz(91),
            scope: Scope {
                link: Some(nz(92)),
                ..BINDING.identity.scope
            },
        },
    };
    let mut first = checked(Owner::new(BINDING, config()?, at(0)))?;
    let mut second = checked(Owner::new(second_binding, config()?, at(0)))?;
    let first_base = checked(first.begin_initial(at(1)))?;
    checked(first.finish(first_base, Outcome::Applied, at(2)))?;
    let second_base = checked(second.begin_initial(at(1)))?;
    checked(second.finish(second_base, Outcome::Applied, at(2)))?;
    let mut source = Source::new(RADIO, origin(0)?.endpoint, at(0));
    let live_first = snapshot(BINDING);
    let live_second = snapshot(second_binding);
    let mut deliveries = Vec::new();
    capture_initial_cohort(
        &mut source,
        &first,
        &second,
        live_first,
        live_second,
        &mut deliveries,
    )?;
    assert_eq!(deliveries.len(), 2);
    assert_eq!(deliveries[0].binding, BINDING);
    assert_eq!(deliveries[1].binding, second_binding);
    assert_eq!(deliveries[0].base, Some(first_base.generation));
    assert_eq!(deliveries[1].base, Some(second_base.generation));
    assert_eq!(deliveries[0].at, at(3));
    assert_eq!(deliveries[1].serial, deliveries[0].serial);

    let first_update = checked(first.begin(deliveries[0], at(4), AGE))?.ok_or("first update")?;
    let second_update = checked(second.begin(deliveries[1], at(4), AGE))?.ok_or("second update")?;
    // No rebind while a beacon transaction is outstanding.
    assert!(checked(source.capture(
        origin(5)?,
        &EVENT,
        [
            Candidate {
                owner: &first,
                vif: &live_first
            },
            Candidate {
                owner: &second,
                vif: &live_second
            }
        ],
        |report| deliveries.push(report),
    ))?);
    assert_eq!(deliveries.len(), 2);
    checked(first.finish(first_update, Outcome::Applied, at(6)))?;
    checked(second.finish(second_update, Outcome::Rejected, at(6)))?;
    assert_eq!(first.begin(deliveries[0], at(7), AGE), Err(Error::Stale));
    assert_eq!(second.begin(deliveries[1], at(7), AGE), Err(Error::Stale));
    assert!(checked(source.capture(
        origin(8)?,
        &EVENT,
        [
            Candidate {
                owner: &first,
                vif: &live_first
            },
            Candidate {
                owner: &second,
                vif: &live_second
            }
        ],
        |report| deliveries.push(report),
    ))?);
    assert_eq!(deliveries.len(), 4);
    assert_eq!(deliveries[2].base, Some(first_update.generation));
    assert_eq!(deliveries[3].base, Some(second_base.generation));
    assert!(deliveries[2].serial > deliveries[0].serial);
    assert_eq!(first.begin(deliveries[2], at(9), AGE), Ok(None));
    assert!(checked(second.begin(deliveries[3], at(9), AGE))?.is_some());
    Ok(())
}

#[test]
fn ingress_filters_unrelated_events_and_rejects_foreign_or_retired_sources() -> Test {
    let mut owner = checked(Owner::new(BINDING, config()?, at(0)))?;
    let first = checked(owner.begin_initial(at(1)))?;
    checked(owner.finish(first, Outcome::Applied, at(2)))?;
    let vif = snapshot(BINDING);
    let candidates = [Candidate {
        owner: &owner,
        vif: &vif,
    }];
    let original = origin(3)?;
    let mut source = Source::new(RADIO, original.endpoint, at(0));
    let mut reports = Vec::new();
    let mut other = EVENT;
    other[0] ^= 1;
    assert!(!checked(source.capture(
        original,
        &other,
        candidates,
        |r| reports.push(r)
    ))?);
    assert!(!checked(source.capture(
        Origin {
            service: Service::HTT,
            ..original
        },
        &EVENT,
        candidates,
        |r| reports.push(r)
    ))?);
    for foreign in [
        Origin {
            endpoint: Endpoint::new(2).ok_or("endpoint")?,
            ..original
        },
        Origin {
            boot: BootIdentity {
                generation: nz(99),
                ..RADIO.boot
            },
            ..original
        },
    ] {
        assert_eq!(
            source.capture(foreign, &EVENT, candidates, |r| reports.push(r)),
            Err(Error::Stale)
        );
    }
    let mut wrong_pdev = EVENT;
    wrong_pdev[8] = 4;
    assert_eq!(
        source.capture(original, &wrong_pdev, candidates, |r| reports.push(r)),
        Err(Error::Stale)
    );
    assert!(
        source
            .capture(original, &EVENT[..EVENT.len() - 1], candidates, |r| reports
                .push(r))
            .is_err()
    );
    assert_eq!(reports, []);
    assert!(checked(source.capture(
        original,
        &EVENT,
        candidates,
        |r| reports.push(r)
    ))?);
    assert_eq!(reports[0].serial, nz(1));
    assert_eq!(
        source.capture(origin(2)?, &EVENT, candidates, |r| reports.push(r)),
        Err(Error::Clock)
    );
    source.close();
    assert_eq!(
        source.capture(origin(4)?, &EVENT, candidates, |r| reports.push(r)),
        Err(Error::Stale)
    );
    assert_eq!(reports.len(), 1);
    Ok(())
}

const HEAD: [u8; 36] = [
    0x80, 0, 0, 0, 255, 255, 255, 255, 255, 255, 2, 1, 2, 3, 4, 5, 2, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 100, 0, 0, 0,
];

#[test]
fn staged_beacon_replaces_only_the_exact_confirmed_mu_ie() -> Test {
    for before_tim in [false, true] {
        let mut owner = checked(Owner::new(BINDING, config()?, at(0)))?;
        let initial = checked(owner.begin_initial(at(1)))?;
        checked(owner.finish(initial, Outcome::Applied, at(2)))?;
        let update =
            checked(owner.begin(observation(1, 3, Some(initial.generation))?, at(4), AGE))?
                .ok_or("update")?;
        let mut old_ie = [0; mu_edca::IE_LEN];
        checked(
            initial
                .advertised
                .ok_or("initial IE")?
                .encode_ie(&mut old_ie),
        )?;
        let mut expected = [0; mu_edca::IE_LEN];
        checked(update.advertised.ok_or("new IE")?.encode_ie(&mut expected))?;
        let mut head = HEAD.to_vec();
        head.extend([0, 3, b'A', b'P', b'1']);
        let mut tail = vec![1, 1, 0x82];
        let offset = if before_tim { head.len() } else { tail.len() };
        if before_tim {
            head.extend(old_ie);
        } else {
            tail.extend(old_ie);
        }
        tail.extend([221, 3, 0x12, 0x34, 0x56]);
        let original_head = head.clone();
        let original_tail = tail.clone();
        checked(owner.stage_beacon(update, at(5), &mut head, &mut tail))?;
        let (actual, original, unchanged, unchanged_original) = if before_tim {
            (&head, &original_head, &tail, &original_tail)
        } else {
            (&tail, &original_tail, &head, &original_head)
        };
        assert_eq!(&actual[..offset], &original[..offset]);
        assert_eq!(&actual[offset..offset + mu_edca::IE_LEN], &expected);
        assert_eq!(
            &actual[offset + mu_edca::IE_LEN..],
            &original[offset + mu_edca::IE_LEN..]
        );
        assert_eq!(unchanged, unchanged_original);
        assert_eq!(owner.confirmed(), None); // private staging is not physical publication.
        checked(owner.finish(update, Outcome::Applied, at(6)))?;
        assert_eq!(owner.confirmed(), Some((update, at(6))));
    }
    Ok(())
}

#[test]
fn malformed_duplicate_and_stale_beacon_base_are_not_modified() -> Test {
    let mut owner = checked(Owner::new(BINDING, config()?, at(0)))?;
    let initial = checked(owner.begin_initial(at(1)))?;
    checked(owner.finish(initial, Outcome::Applied, at(2)))?;
    let update = checked(owner.begin(observation(1, 3, Some(initial.generation))?, at(4), AGE))?
        .ok_or("update")?;
    let mut old_ie = [0; mu_edca::IE_LEN];
    checked(
        initial
            .advertised
            .ok_or("initial IE")?
            .encode_ie(&mut old_ie),
    )?;
    let mut wrong_count = old_ie;
    wrong_count[3] ^= 1;
    let mut malformed = old_ie;
    malformed[6] = 0;
    for (mut tail, expected) in [
        (vec![], Error::Template),
        (malformed.to_vec(), Error::Template),
        ([old_ie, old_ie].concat(), Error::Template),
        (wrong_count.to_vec(), Error::Stale),
        (old_ie[..old_ie.len() - 1].to_vec(), Error::Template),
    ] {
        let before = tail.clone();
        let mut head = HEAD;
        assert_eq!(
            owner.stage_beacon(update, at(5), &mut head, &mut tail),
            Err(expected)
        );
        assert_eq!(head, HEAD);
        assert_eq!(tail, before);
    }
    let mut head = HEAD.to_vec();
    head.extend(old_ie);
    let mut tail = old_ie;
    let before = head.clone();
    assert_eq!(
        owner.stage_beacon(update, at(5), &mut head, &mut tail),
        Err(Error::Template)
    );
    assert_eq!(head, before);
    assert_eq!(tail, old_ie);
    checked(owner.finish(update, Outcome::Rejected, at(6)))?;
    assert_eq!(owner.confirmed(), Some((initial, at(2))));
    Ok(())
}
