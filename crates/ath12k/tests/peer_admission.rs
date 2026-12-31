// SPDX-License-Identifier: GPL-2.0-only
use std::{collections::BTreeMap, num::NonZeroU64};
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::peer::{
        TopologyError,
        admission::{
            EndpointDifference, EndpointField, Error, HostEndpoints, HostSample, Sample, Session,
        },
    },
    qmi::diagnostic::PeerMlo,
    qmi_session::{Endpoint, Identity},
    transport::BootIdentity,
};

const CHIPS: [Chip; 2] = [Chip::Ipq5332, Chip::Qcn6432];
const BOOTS: [BootIdentity; 2] = [
    BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    BootIdentity {
        device: NonZeroU64::MAX,
        generation: NonZeroU64::MIN,
    },
];
const ORIGINS: [Identity; 2] = [
    Identity {
        boot: BOOTS[0],
        endpoint: Endpoint { node: 7, port: 4 },
        incarnation: NonZeroU64::MIN,
    },
    Identity {
        boot: BOOTS[1],
        endpoint: Endpoint { node: 7, port: 5 },
        incarnation: NonZeroU64::MIN,
    },
];

fn field<'a>(fields: &mut impl Iterator<Item = &'a str>, prefix: &str) -> Result<&'a str, String> {
    fields
        .next()
        .and_then(|f| f.strip_prefix(prefix))
        .ok_or_else(|| format!("missing {prefix}"))
}

fn registers(family: PeerMlo, kind: &str, phase: u8) -> Result<[BTreeMap<u32, u32>; 2], String> {
    let mut values = [BTreeMap::new(), BTreeMap::new()];
    let wanted = phase.to_string();
    let fixture = match family {
        PeerMlo::RxDmaReo => include_str!("fixtures/wave7-rxmlo-admission.txt"),
        PeerMlo::Tqm => include_str!("fixtures/wave7-tqmmlo-admission.txt"),
    };
    for line in fixture.lines() {
        let mut fields = line.split_whitespace();
        assert_eq!(fields.next(), Some("wave7-group:"));
        if fields.next() != Some(kind) {
            continue;
        }
        let member = match field(&mut fields, "member=")? {
            "c000000.wifi" => 0,
            "soc@0:wifi" => 1,
            _ => return Err("unknown member".into()),
        };
        if field(&mut fields, "phase=")? != wanted {
            continue;
        }
        let index = field(&mut fields, "ring=")?
            .parse::<usize>()
            .map_err(|e| e.to_string())?;
        let ring = *family.rings(CHIPS[member]).get(index).ok_or("ring")?;
        if matches!(kind, "rxmlo-reo" | "tqmmlo-host") {
            assert_eq!(field(&mut fields, "held=")?, "1");
        }
        let raw = field(&mut fields, "words=")?;
        let base = ring.base();
        let registers = [
            base,
            base + 4,
            base + 8,
            base + 0xc,
            base + 0x10,
            ring.writeback(),
            ring.writeback() + 4,
            base + 0x74,
            base + 0x7c,
            base + 0x80,
            base + 0x84,
            base + 0x88,
        ];
        assert_eq!(raw.split(':').count(), registers.len());
        for (addr, value) in registers.into_iter().zip(raw.split(':')) {
            let word = u32::from_str_radix(value, 16).map_err(|e| e.to_string())?;
            assert!(values[member].insert(addr, word).is_none());
        }
    }
    let count = if kind == "rxmlo-reo" { 24 } else { 48 };
    assert!(values.iter().all(|member| member.len() == count));
    Ok(values)
}

fn samples(family: PeerMlo, phase: u8) -> Result<[Sample; 2], String> {
    let kind = match family {
        PeerMlo::RxDmaReo => "rxmlo-sample",
        PeerMlo::Tqm => "tqmmlo-sample",
    };
    let values = registers(family, kind, phase)?;
    let read = |member: usize| {
        Sample::read(BOOTS[member], CHIPS[member], family, |r| {
            values[member]
                .get(&r.offset())
                .copied()
                .ok_or_else(|| r.offset())
        })
        .map_err(|e| format!("{e:?}"))
    };
    Ok([read(0)?, read(1)?])
}

fn host(family: PeerMlo, phase: u8) -> Result<[HostSample; 2], String> {
    let kind = match family {
        PeerMlo::RxDmaReo => "rxmlo-reo",
        PeerMlo::Tqm => "tqmmlo-host",
    };
    let values = registers(family, kind, phase)?;
    let read = |member: usize| {
        HostSample::read(BOOTS[member], CHIPS[member], family, |r| {
            assert!(r.offset >= 0x00a3_0000 && r.offset < 0x00a4_0000);
            values[member].get(&r.offset).copied().ok_or(r.offset)
        })
        .map_err(|e| format!("{e:?}"))
    };
    Ok([read(0)?, read(1)?])
}

fn check_physical_family(family: PeerMlo) -> Result<(), String> {
    let initial = samples(family, 0)?;
    let held = samples(family, 1)?;
    let mut session = Session::new(ORIGINS, &initial).map_err(|e| format!("{e:?}"))?;
    let mut current = initial;
    assert!(!session.complete());
    for (member, index) in [(0, 0), (1, 1), (0, 2), (1, 3)] {
        let op = session
            .next(&current)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("missing operation")?;
        assert_eq!(op.origin, ORIGINS[member]);
        assert_eq!(op.member, member);
        assert_eq!(op.control.ring(), family.rings(CHIPS[member])[index]);
        assert_eq!(op.control.word(), 3);
        assert_eq!(session.pending(), Some(op));
        // A successful QMI result alone cannot advance the hardware sequence.
        assert_eq!(session.next(&current), Err(Error::NotHeld));
        assert_eq!(session.pending(), Some(op));
        current[member].endpoints[index] = held[member].endpoints[index];
    }
    assert_eq!(current, held);
    assert_eq!(session.next(&held), Ok(None));
    assert!(session.complete());
    for phase in [1, 2] {
        let independent = host(family, phase)?;
        assert_eq!(session.verify_host(&independent), Ok(()));
    }
    let mut changed = host(family, 2)?;
    let target = match &mut changed[0].endpoints {
        HostEndpoints::Reo(rings) => &mut rings[0],
        HostEndpoints::Tqm(rings) => &mut rings[0],
    };
    target.geometry.misc |= 0x40;
    assert_eq!(session.verify_host(&changed), Err(Error::NotHeld));
    changed = host(family, 2)?;
    let target = match &mut changed[0].endpoints {
        HostEndpoints::Reo(rings) => &mut rings[0],
        HostEndpoints::Tqm(rings) => &mut rings[0],
    };
    let original = target.progress.route.pointer_read;
    target.progress.route.pointer_read += 4;
    assert_eq!(
        session.verify_host(&changed),
        Err(Error::Changed {
            member: 0,
            ring: family.rings(CHIPS[0])[if family == PeerMlo::RxDmaReo { 2 } else { 0 }],
            difference: EndpointDifference {
                field: EndpointField::PointerRead,
                original,
                observed: original + 4
            },
        })
    );
    Ok(())
}

#[test]
fn original_physical_rx_and_tqm_gates_close_source_first_and_host_readback_survives_off()
-> Result<(), String> {
    check_physical_family(PeerMlo::RxDmaReo)?;
    check_physical_family(PeerMlo::Tqm)
}

#[test]
fn no_further_write_after_reenable_busy_geometry_or_foreign_epoch() -> Result<(), String> {
    let family = PeerMlo::Tqm;
    let initial = samples(family, 0)?;
    let held = samples(family, 1)?;
    let mut session = Session::new(ORIGINS, &initial).map_err(|e| format!("{e:?}"))?;
    let first = session
        .next(&initial)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("first")?;
    let mut current = initial;
    current[0].endpoints[0] = held[0].endpoints[0];
    let second = session
        .next(&current)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("second")?;
    assert_eq!(first.member, 0);
    assert_eq!(second.member, 1);
    current[1].endpoints[1] = held[1].endpoints[1];
    let mut reenabled = current;
    reenabled[0].endpoints[0] = initial[0].endpoints[0];
    assert_eq!(session.next(&reenabled), Err(Error::NotHeld));
    let mut busy = current;
    busy[0].endpoints[0].engine |= 0x80;
    assert_eq!(session.next(&busy), Err(Error::Busy));
    let mut changed = current;
    changed[0].endpoints[2].geometry.base_lsb += 4;
    assert_eq!(
        session.next(&changed),
        Err(Error::Changed {
            member: 0,
            ring: family.rings(CHIPS[0])[2],
            difference: EndpointDifference {
                field: EndpointField::BaseLow,
                original: u64::from(current[0].endpoints[2].geometry.base_lsb),
                observed: u64::from(changed[0].endpoints[2].geometry.base_lsb),
            },
        })
    );
    let mut foreign = current;
    foreign[1].boot = BOOTS[0];
    assert_eq!(
        session.next(&foreign),
        Err(Error::Topology(TopologyError::Foreign))
    );
    let mut wrong_layout = current;
    wrong_layout[1].chip = Chip::Ipq5332;
    assert_eq!(
        session.next(&wrong_layout),
        Err(Error::Topology(TopologyError::Foreign))
    );
    wrong_layout = current;
    wrong_layout[1].family = PeerMlo::RxDmaReo;
    assert_eq!(
        session.next(&wrong_layout),
        Err(Error::Topology(TopologyError::Foreign))
    );
    assert_eq!(session.pending(), Some(second));
    assert!(!session.complete());
    let mut unpaired = initial;
    unpaired[0].endpoints[2].geometry.base_lsb += 4;
    assert!(matches!(
        Session::new(ORIGINS, &unpaired),
        Err(Error::Topology(TopologyError::Unpaired))
    ));
    Ok(())
}

#[test]
fn fourth_native_powered_capture_rejects_unpaired_rx_dma_producers() -> Result<(), String> {
    use wireless_ath12k::dp_hw::peer::{
        DescriptorGeometry, EndpointProgress, PeerRoute, admission::Endpoint as PeerEndpoint,
    };
    // Actual 2026-12-11 powered diagnostic terminal, before MLO setup was implemented.
    let mut samples = core::array::from_fn(|member| Sample {
        boot: BOOTS[member],
        chip: CHIPS[member],
        family: PeerMlo::RxDmaReo,
        endpoints: [PeerEndpoint::default(); 4],
    });
    let mut seen = [[false; 4]; 2];
    for line in include_str!("fixtures/wave7-native-rxdma-unpaired.txt").lines() {
        let mut parts = line.split_whitespace();
        let member = field(&mut parts, "member=")?
            .parse::<usize>()
            .map_err(|e| e.to_string())?;
        assert_eq!(field(&mut parts, "family=")?, "RxDmaReo");
        let ring = match field(&mut parts, "ring=")? {
            "RxDmaOut1" => 0,
            "RxDmaOut2" => 1,
            "ReoIn1" => 2,
            "ReoIn2" => 3,
            _ => return Err("unknown endpoint".into()),
        };
        let member_seen = seen.get_mut(member).ok_or("foreign member")?;
        assert!(!member_seen[ring]);
        member_seen[ring] = true;
        let number = |name: &str| -> Result<u64, String> {
            line.split_once(name)
                .ok_or_else(|| format!("missing {name}"))?
                .1
                .split([',', ' ', '}'])
                .next()
                .ok_or("missing value")?
                .parse::<u64>()
                .map_err(|e| e.to_string())
        };
        let word = |name| u32::try_from(number(name)?).map_err(|e| e.to_string());
        samples[member].endpoints[ring] = PeerEndpoint {
            geometry: DescriptorGeometry {
                base_lsb: word("base_lsb: ")?,
                base_msb: word("base_msb: ")?,
                misc: word("misc: ")?,
                writeback: number("writeback: ")?,
            },
            progress: EndpointProgress {
                id: word("id: ")?,
                status: word("status: ")?,
                route: PeerRoute {
                    doorbell: number("doorbell: ")?,
                    pointer_read: number("pointer_read: ")?,
                },
            },
            engine: word("engine: ")?,
        };
    }
    assert_eq!(seen, [[true; 4]; 2]);
    assert!(samples.iter().all(|sample| {
        sample.endpoints[2..]
            .iter()
            .all(|endpoint| !endpoint.geometry.configured())
    }));
    assert!(samples[0].endpoints[0].geometry.configured());
    assert!(samples[1].endpoints[1].geometry.configured());
    assert!(matches!(
        Session::new(ORIGINS, &samples),
        Err(Error::Topology(TopologyError::Unpaired))
    ));
    Ok(())
}

#[test]
fn held_reo_reports_engine_change_without_confusing_idle_or_enable() -> Result<(), String> {
    let family = PeerMlo::RxDmaReo;
    let initial = samples(family, 0)?;
    let held = samples(family, 1)?;
    let mut session = Session::new(ORIGINS, &initial).map_err(|e| format!("{e:?}"))?;
    let mut current = initial;
    while let Some(op) = session.next(&current).map_err(|e| format!("{e:?}"))? {
        let index = family
            .rings(CHIPS[op.member])
            .iter()
            .position(|&ring| ring == op.control.ring())
            .ok_or("ring")?;
        current[op.member].endpoints[index] = held[op.member].endpoints[index];
    }
    let mut changed = host(family, 2)?;
    let HostEndpoints::Reo(rings) = &mut changed[0].endpoints else {
        return Err("wrong endpoint family".into());
    };
    rings[0].geometry.misc ^= 0x80;
    assert_eq!(session.verify_host(&changed), Ok(()));
    let HostEndpoints::Reo(rings) = &mut changed[0].endpoints else {
        return Err("wrong endpoint family".into());
    };
    let original = rings[0].engine;
    rings[0].engine ^= 0x8000;
    assert_eq!(
        session.verify_host(&changed),
        Err(Error::Changed {
            member: 0,
            ring: family.rings(CHIPS[0])[2],
            difference: EndpointDifference {
                field: EndpointField::Engine,
                original: u64::from(original),
                observed: u64::from(original ^ 0x8000)
            },
        })
    );
    Ok(())
}

// Old physical captures contain engine/geometry but not timer/status.
// These tests intentionally synthesize those additional fields; they
// exercise the proposed sequence rather than claim physical fetch-stop.
use wireless_ath12k::{
    dp_hw::peer::admission::fetch::{
        Error as FetchError, FetchControl, FetchSession, Prefetch, PrefetchSample, Step,
    },
    qmi::diagnostic::{Command, ConsumerPrefetch, ReadResult},
};

fn synthetic_prefetch(samples: &[Sample; 2]) -> Prefetch {
    samples.each_ref().map(|sample| {
        let rings = sample.family.rings(sample.chip);
        PrefetchSample {
            boot: sample.boot,
            chip: sample.chip,
            family: sample.family,
            consumers: core::array::from_fn(|index| {
                rings[index].consumer_prefetch().map(|_| ConsumerPrefetch {
                    timer: ReadResult::Word(if sample.endpoints[index].geometry.configured() {
                        3
                    } else {
                        0
                    }),
                    status: ReadResult::Word(0),
                })
            }),
        }
    })
}

fn step_location(step: Step, family: PeerMlo) -> Result<(usize, usize), String> {
    let (member, ring) = match step {
        Step::Fetch(op) => (op.member(), op.ring()),
        Step::Enable(op) => (op.member, op.control.ring()),
    };
    let index = family
        .rings(CHIPS[member])
        .iter()
        .position(|&candidate| candidate == ring)
        .ok_or("foreign ring")?;
    Ok((member, index))
}

fn apply_fetch_step(
    current: &mut [Sample; 2],
    prefetch: &mut Prefetch,
    step: Step,
) -> Result<(), String> {
    let (member, index) = step_location(step, current[0].family)?;
    match step {
        Step::Fetch(op) => match op.kind() {
            FetchControl::Timer => {
                prefetch[member].consumers[index]
                    .as_mut()
                    .ok_or("not a consumer")?
                    .timer = ReadResult::Word(op.word());
            }
            FetchControl::Interval => current[member].endpoints[index].engine = op.word(),
        },
        Step::Enable(op) => current[member].endpoints[index].geometry.misc = op.control.word(),
    }
    Ok(())
}

fn check_fetch_wire(
    family: PeerMlo,
    member: usize,
    index: usize,
    op: wireless_ath12k::dp_hw::peer::admission::fetch::FetchWrite,
) -> Result<(), String> {
    assert_eq!(
        op.before(),
        if op.kind() == FetchControl::Timer {
            3
        } else {
            0x000a_0415
        }
    );
    assert!(op.matches_before(op.before()));
    assert!(!op.matches_before(op.word()));
    assert!(!op.matches_before(op.before() ^ 0x8000));
    let expected_register = match (family, member, index, op.kind()) {
        (PeerMlo::RxDmaReo, 0, 2, FetchControl::Timer) => 0x00a3_8150_u32,
        (PeerMlo::RxDmaReo, 1, 3, FetchControl::Timer) => 0x00a3_81e0,
        (PeerMlo::RxDmaReo, 0, 0, FetchControl::Interval) => 0x0094_286c,
        (PeerMlo::RxDmaReo, 1, 1, FetchControl::Interval) => 0x0094_28fc,
        (PeerMlo::RxDmaReo, 0, 2, FetchControl::Interval) => 0x00a3_8184,
        (PeerMlo::RxDmaReo, 1, 3, FetchControl::Interval) => 0x00a3_8214,
        (PeerMlo::Tqm, 0, 2, FetchControl::Timer) => 0x00a3_c544,
        (PeerMlo::Tqm, 1, 3, FetchControl::Timer) => 0x00a3_c5d8,
        (PeerMlo::Tqm, 0, 0, FetchControl::Interval) => 0x00a3_c698,
        (PeerMlo::Tqm, 1, 1, FetchControl::Interval) => 0x00a3_c72c,
        (PeerMlo::Tqm, 0, 2, FetchControl::Interval) => 0x00a3_c578,
        (PeerMlo::Tqm, 1, 3, FetchControl::Interval) => 0x00a3_c60c,
        _ => return Err("unexpected fetch control".into()),
    };
    assert_eq!(
        op.register()
            .map(wireless_ath12k::qmi::diagnostic::RegisterWord::offset),
        Some(expected_register)
    );
    let mut wire = [0; 30];
    assert_eq!(
        Command::MloFetch(op)
            .encode(0xabcd, &mut wire)
            .map_err(|e| format!("{e:?}"))?,
        30
    );

    let expected_payload = if op.kind() == FetchControl::Timer {
        [0; 4]
    } else {
        [5, 4, 10, 0]
    };
    assert_eq!(&wire[..10], &[0, 0xcd, 0xab, 0x31, 0, 23, 0, 1, 4, 0]);
    assert_eq!(&wire[10..14], &expected_register.to_le_bytes());
    assert_eq!(&wire[14..26], &[2, 4, 0, 0, 0, 0, 0, 3, 6, 0, 4, 0]);
    assert_eq!(&wire[26..], &expected_payload);
    Ok(())
}

#[test]
fn vendor_fetch_closure_clears_both_ends_before_source_first_enable() -> Result<(), String> {
    for family in [PeerMlo::RxDmaReo, PeerMlo::Tqm] {
        let initial = samples(family, 0)?;
        let mut current = initial;
        let mut prefetch = synthetic_prefetch(&initial);
        let mut session =
            FetchSession::new(ORIGINS, &initial, &prefetch).map_err(|e| format!("{e:?}"))?;
        let expected = [
            (Some(FetchControl::Timer), 0, 2),
            (Some(FetchControl::Timer), 1, 3),
            (Some(FetchControl::Interval), 0, 0),
            (Some(FetchControl::Interval), 1, 1),
            (Some(FetchControl::Interval), 0, 2),
            (Some(FetchControl::Interval), 1, 3),
            (None, 0, 0),
            (None, 1, 1),
            (None, 0, 2),
            (None, 1, 3),
        ];
        for (kind, member, index) in expected {
            let step = session
                .next(&current, &prefetch)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing step")?;
            assert_eq!(step_location(step, family)?, (member, index));
            match step {
                Step::Fetch(op) => {
                    assert_eq!(Some(op.kind()), kind);
                    assert_eq!(op.origin(), ORIGINS[member]);
                    assert_eq!(
                        op.word(),
                        if op.kind() == FetchControl::Timer {
                            0
                        } else {
                            0x000a_0405
                        }
                    );
                    check_fetch_wire(family, member, index, op)?;
                }
                Step::Enable(op) => {
                    assert_eq!(kind, None);
                    assert_eq!(op.control.word(), 3);
                    assert_eq!(op.origin, ORIGINS[member]);
                }
            }
            // No readback means no new step. Original pending operation remains.
            assert!(session.next(&current, &prefetch).is_err());
            assert_eq!(session.pending(), Some(step));
            assert!(!session.complete());
            apply_fetch_step(&mut current, &mut prefetch, step)?;
        }
        assert_eq!(session.next(&current, &prefetch), Ok(None));
        assert!(session.complete());
        assert_eq!(session.original(), &initial);
        assert_eq!(session.original_timers()[0][2], Some(3));
        // Reobserve the exact host endpoint layout using independently
        // captured enable-only geometry and the expected interval change.
        let mut independent = host(family, 2)?;
        for (member, sample) in independent.iter_mut().enumerate() {
            let (start, endpoints): (
                usize,
                &mut [wireless_ath12k::dp_hw::peer::admission::Endpoint],
            ) = match &mut sample.endpoints {
                HostEndpoints::Reo(rings) => (2, rings),
                HostEndpoints::Tqm(rings) => (0, rings),
            };
            for (index, endpoint) in endpoints.iter_mut().enumerate() {
                endpoint.engine = current[member].endpoints[start + index].engine;
            }
        }
        assert_eq!(session.verify_host(&independent, &prefetch), Ok(()));
        // The timer is independently held, not just inferred from enable.
        prefetch[0].consumers[2].as_mut().ok_or("timer")?.timer = ReadResult::Word(3);
        assert_eq!(
            session.verify_host(&independent, &prefetch),
            Err(FetchError::TimerChanged {
                member: 0,
                ring: family.rings(CHIPS[0])[2],
                expected: 0,
                observed: 3,
            })
        );
        prefetch[0].consumers[2].as_mut().ok_or("timer")?.timer = ReadResult::Word(0);
        let target = match &mut independent[0].endpoints {
            HostEndpoints::Reo(rings) => &mut rings[0],
            HostEndpoints::Tqm(rings) => &mut rings[2],
        };
        target.engine |= 0x10;
        assert!(matches!(
            session.verify_host(&independent, &prefetch),
            Err(FetchError::Admission(Error::Changed {
                difference: EndpointDifference {
                    field: EndpointField::Engine,
                    ..
                },
                ..
            }))
        ));
    }
    Ok(())
}

#[test]
fn fetch_closure_rejects_unavailable_or_nonempty_prefetch_and_early_foreign_changes()
-> Result<(), String> {
    let family = PeerMlo::RxDmaReo;
    let initial = samples(family, 0)?;
    let mut prefetch = synthetic_prefetch(&initial);
    let mut bad = prefetch;
    bad[0].consumers[2].as_mut().ok_or("timer")?.status = ReadResult::Unavailable(0xdead_c0de);
    assert!(matches!(
        FetchSession::new(ORIGINS, &initial, &bad),
        Err(FetchError::Prefetch { member: 0, .. })
    ));
    bad = prefetch;
    bad[0].consumers[2].as_mut().ok_or("timer")?.status = ReadResult::Word(0x0001_0000);
    assert!(matches!(
        FetchSession::new(ORIGINS, &initial, &bad),
        Err(FetchError::Prefetched {
            member: 0,
            count: 1,
            ..
        })
    ));
    let mut session =
        FetchSession::new(ORIGINS, &initial, &prefetch).map_err(|e| format!("{e:?}"))?;
    let mut current = initial;
    let first = session
        .next(&current, &prefetch)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("first timer")?;
    apply_fetch_step(&mut current, &mut prefetch, first)?;
    let mut changed = current;
    changed[1].endpoints[1].engine ^= 0x8000;
    assert!(matches!(
        session.next(&changed, &prefetch),
        Err(FetchError::Admission(Error::Changed { member: 1, .. }))
    ));
    assert_eq!(session.pending(), Some(first));
    changed = current;
    changed[1].boot = BOOTS[0];
    assert!(matches!(
        session.next(&changed, &prefetch),
        Err(FetchError::Admission(Error::Topology(
            TopologyError::Foreign
        )))
    ));
    let second = session
        .next(&current, &prefetch)
        .map_err(|e| format!("{e:?}"))?
        .ok_or("second timer")?;
    apply_fetch_step(&mut current, &mut prefetch, second)?;
    // Reopened earlier timer blocks the next interval operation.
    prefetch[0].consumers[2].as_mut().ok_or("timer")?.timer = ReadResult::Word(3);
    assert!(matches!(
        session.next(&current, &prefetch),
        Err(FetchError::TimerChanged {
            member: 0,
            expected: 0,
            observed: 3,
            ..
        })
    ));
    assert_eq!(session.pending(), Some(second));
    Ok(())
}

#[test]
fn fetch_closure_skips_already_held_controls_and_never_touches_dormant_rings() -> Result<(), String>
{
    let family = PeerMlo::Tqm;
    let mut initial = samples(family, 0)?;
    for sample in &mut initial {
        for endpoint in &mut sample.endpoints {
            if endpoint.geometry.configured() {
                endpoint.engine &= !0x70;
            }
        }
    }
    let mut current = initial;
    let mut prefetch = synthetic_prefetch(&initial);
    for (member, sample) in initial.iter().enumerate() {
        for (index, endpoint) in sample.endpoints.iter().enumerate() {
            if let Some(value) = &mut prefetch[member].consumers[index] {
                // A dormant control may be nonzero but does not name a ring.
                value.timer = ReadResult::Word(if endpoint.geometry.configured() { 0 } else { 3 });
            }
        }
    }
    let mut session =
        FetchSession::new(ORIGINS, &initial, &prefetch).map_err(|e| format!("{e:?}"))?;
    for _ in 0..4 {
        let step = session
            .next(&current, &prefetch)
            .map_err(|e| format!("{e:?}"))?
            .ok_or("missing enable")?;
        assert!(matches!(step, Step::Enable(_)));
        apply_fetch_step(&mut current, &mut prefetch, step)?;
    }
    assert_eq!(session.next(&current, &prefetch), Ok(None));
    assert!(session.complete());
    Ok(())
}

#[test]
fn fetch_samples_read_only_original_consumer_registers_and_reject_foreign_origin()
-> Result<(), String> {
    let family = PeerMlo::Tqm;
    let initial = samples(family, 0)?;
    let mut prefetch = synthetic_prefetch(&initial);
    let mut offsets = Vec::new();
    let sampled = PrefetchSample::read(BOOTS[1], CHIPS[1], family, |reg| {
        offsets.push(reg.offset());
        Ok::<_, String>(ReadResult::Word(0))
    })?;
    assert_eq!(
        offsets,
        [0x00a3_c548, 0x00a3_c54c, 0x00a3_c5d8, 0x00a3_c5dc]
    );
    assert!(sampled.consumers[..2].iter().all(Option::is_none));
    let mut session =
        FetchSession::new(ORIGINS, &initial, &prefetch).map_err(|e| format!("{e:?}"))?;
    prefetch[1].boot = BOOTS[0];
    assert!(matches!(
        session.next(&initial, &prefetch),
        Err(FetchError::Admission(Error::Topology(
            TopologyError::Foreign
        )))
    ));
    assert_eq!(session.pending(), None);
    prefetch[1].boot = BOOTS[1];
    prefetch[1].chip = CHIPS[0];
    assert!(matches!(
        session.next(&initial, &prefetch),
        Err(FetchError::Admission(Error::Topology(
            TopologyError::Foreign
        )))
    ));
    assert_eq!(session.pending(), None);
    prefetch[1].chip = CHIPS[1];
    prefetch[1].family = PeerMlo::RxDmaReo;
    assert!(matches!(
        session.next(&initial, &prefetch),
        Err(FetchError::Admission(Error::Topology(
            TopologyError::Foreign
        )))
    ));
    assert_eq!(session.pending(), None);
    Ok(())
}

#[test]
fn peer_fetch_command_rejects_foreign_layout_and_service_before_reserving_lane()
-> Result<(), String> {
    use wireless_ath12k::firmware_boot::{
        Boot, Calibration, Error as BootError, M3Loader, MemoryMode, Phase, Policy,
    };
    let family = PeerMlo::Tqm;
    let initial = samples(family, 0)?;
    let prefetch = synthetic_prefetch(&initial);
    let mut session =
        FetchSession::new(ORIGINS, &initial, &prefetch).map_err(|e| format!("{e:?}"))?;
    let Some(Step::Fetch(op)) = session
        .next(&initial, &prefetch)
        .map_err(|e| format!("{e:?}"))?
    else {
        return Err("missing original timer operation".into());
    };
    let command = Command::MloFetch(op);
    let policy = Policy {
        calibration: Calibration::Optional,
        memory: MemoryMode::Dynamic,
        auxiliary: true,
        m3: M3Loader::Remoteproc,
        chip: Chip::Ipq5332,
    };
    let mut wire = [0; 30];
    let mut foreign_chip: Boot<&[u8]> = Boot::new(
        ORIGINS[0],
        Policy {
            chip: Chip::Qcn6432,
            ..policy
        },
    );
    assert_eq!(
        foreign_chip.prepare_diagnostic(command, &mut wire),
        Err(BootError::WrongDiagnosticLayout)
    );
    let mut foreign_service: Boot<&[u8]> = Boot::new(
        Identity {
            incarnation: NonZeroU64::MAX,
            ..ORIGINS[0]
        },
        policy,
    );
    assert_eq!(
        foreign_service.prepare_diagnostic(command, &mut wire),
        Err(BootError::WrongRequest)
    );
    let mut original: Boot<&[u8]> = Boot::new(ORIGINS[0], policy);
    assert_eq!(
        original.prepare_diagnostic(command, &mut wire),
        Err(BootError::WrongPhase(Phase::Phy))
    );
    assert_eq!(wire, [0; 30]);
    Ok(())
}

#[test]
fn host_prefetch_observes_only_qualified_umac_consumers_and_rejects_unavailable()
-> Result<(), String> {
    use wireless_ath12k::srng_hw::Space;
    for (family, expected) in [
        (
            PeerMlo::RxDmaReo,
            [0x00a3_8150, 0x00a3_8154, 0x00a3_81e0, 0x00a3_81e4],
        ),
        (
            PeerMlo::Tqm,
            [0x00a3_c548, 0x00a3_c54c, 0x00a3_c5d8, 0x00a3_c5dc],
        ),
    ] {
        let mut offsets = Vec::new();
        let sample = PrefetchSample::read_host(BOOTS[1], CHIPS[1], family, |reg| {
            assert_eq!(reg.space, Space::Device);
            offsets.push(reg.offset);
            Ok::<_, String>(if reg.offset == expected[0] { 3 } else { 0 })
        })
        .map_err(|e| format!("{e:?}"))?;
        assert_eq!(offsets, expected);
        assert!(sample.consumers[..2].iter().all(Option::is_none));
        assert_eq!(
            sample.consumers[2].and_then(ConsumerPrefetch::mode),
            Some(3)
        );
        assert!(
            PrefetchSample::read_host(BOOTS[1], CHIPS[1], family, |_| Ok::<_, String>(0xdead_c0de))
                .is_err()
        );
    }
    Ok(())
}

#[test]
fn final_original_member_check_detects_rx_dma_reopening_without_the_other_firmware_lane()
-> Result<(), String> {
    let family = PeerMlo::RxDmaReo;
    let original = samples(family, 0)?;
    let mut current = original;
    let mut prefetch = synthetic_prefetch(&original);
    let mut session =
        FetchSession::new(ORIGINS, &original, &prefetch).map_err(|e| format!("{e:?}"))?;
    assert_eq!(
        session.verify_member(0, &current[0], &prefetch[0]),
        Err(FetchError::Admission(Error::NotHeld))
    );
    while let Some(step) = session
        .next(&current, &prefetch)
        .map_err(|e| format!("{e:?}"))?
    {
        apply_fetch_step(&mut current, &mut prefetch, step)?;
    }
    assert!(session.complete());
    for member in 0..2 {
        assert_eq!(
            session.verify_member(member, &current[member], &prefetch[member]),
            Ok(())
        );
    }
    // Host reobservation does not see either RXDMA producer; the still
    // running QCN firmware must confirm its original local controls.
    current[1].endpoints[1].engine |= 0x10;
    assert!(matches!(
        session.verify_member(1, &current[1], &prefetch[1]),
        Err(FetchError::Admission(Error::Changed {
            member: 1,
            difference: EndpointDifference {
                field: EndpointField::Engine,
                ..
            },
            ..
        }))
    ));
    current[1].endpoints[1].engine &= !0x10;
    current[1].endpoints[1].geometry.misc |= 0x40;
    assert_eq!(
        session.verify_member(1, &current[1], &prefetch[1]),
        Err(FetchError::Admission(Error::NotHeld))
    );
    current[1].endpoints[1].geometry.misc &= !0x40;
    prefetch[1].consumers[3].as_mut().ok_or("prefetch")?.status = ReadResult::Word(0x0001_0000);
    assert!(matches!(
        session.verify_member(1, &current[1], &prefetch[1]),
        Err(FetchError::Prefetched {
            member: 1,
            count: 1,
            ..
        })
    ));
    prefetch[1].consumers[3].as_mut().ok_or("prefetch")?.status = ReadResult::Word(0);
    assert_eq!(session.verify_member(1, &current[1], &prefetch[1]), Ok(()));
    assert!(matches!(
        session.verify_member(1, &current[0], &prefetch[0]),
        Err(FetchError::Admission(Error::Topology(
            TopologyError::Foreign
        )))
    ));
    assert!(matches!(
        session.verify_member(2, &current[0], &prefetch[0]),
        Err(FetchError::Admission(Error::Topology(
            TopologyError::Foreign
        )))
    ));
    assert_eq!(session.pending(), None);
    Ok(())
}

#[test]
fn dormant_doorbell_initialization_does_not_change_original_peer_ownership() -> Result<(), String> {
    let family = PeerMlo::RxDmaReo;
    let mut original = samples(family, 0)?;
    // Exact 2026-12-12 physical IPQ5332 REO IN2 snapshot, before
    // PMAC bit12 and at the failed WSIB baseline revalidation.
    let dormant = wireless_ath12k::dp_hw::peer::admission::Endpoint {
        geometry: wireless_ath12k::dp_hw::peer::DescriptorGeometry {
            misc: 0x80,
            ..Default::default()
        },
        ..Default::default()
    };
    original[0].endpoints[3] = dormant;
    let mut current = original;
    let mut prefetch = synthetic_prefetch(&original);
    // Actual dormant consumer timer remains 3, with zero prefetched entries.
    prefetch[0].consumers[3]
        .as_mut()
        .ok_or("dormant timer")?
        .timer = ReadResult::Word(3);
    let mut session =
        FetchSession::new(ORIGINS, &original, &prefetch).map_err(|e| format!("{e:?}"))?;
    while let Some(step) = session
        .next(&current, &prefetch)
        .map_err(|e| format!("{e:?}"))?
    {
        apply_fetch_step(&mut current, &mut prefetch, step)?;
    }
    let mut independent = host(family, 2)?;
    let HostEndpoints::Reo(rings) = &mut independent[0].endpoints else {
        return Err("wrong endpoint family".into());
    };
    rings[0].engine = current[0].endpoints[2].engine;
    rings[1] = dormant;
    rings[1].progress.route.doorbell = 0x0010_00a9_9114;
    let HostEndpoints::Reo(rings) = &mut independent[1].endpoints else {
        return Err("wrong endpoint family".into());
    };
    rings[0] = current[1].endpoints[2];
    rings[1] = current[1].endpoints[3];
    assert_eq!(session.verify_host(&independent, &prefetch), Ok(()));
    current[0].endpoints[3].progress.route.doorbell = 0x0010_00a9_9114;
    assert_eq!(session.verify_member(0, &current[0], &prefetch[0]), Ok(()));
    assert_eq!(session.original()[0].endpoints[3], dormant);

    let mut changed = current[0];
    changed.endpoints[3].progress.route.doorbell += 1;
    assert_eq!(
        session.verify_member(0, &changed, &prefetch[0]),
        Err(FetchError::Admission(Error::Busy))
    );
    changed = current[0];
    changed.endpoints[3].progress.route.pointer_read = 0x1000;
    assert_eq!(
        session.verify_member(0, &changed, &prefetch[0]),
        Err(FetchError::Admission(Error::Busy))
    );
    changed = current[0];
    changed.endpoints[3].engine = 0x10;
    assert!(matches!(
        session.verify_member(0, &changed, &prefetch[0]),
        Err(FetchError::Admission(Error::Changed { .. }))
    ));
    changed = current[0];
    changed.endpoints[2].progress.route.doorbell += 4;
    assert!(matches!(
        session.verify_member(0, &changed, &prefetch[0]),
        Err(FetchError::Admission(Error::Changed {
            difference: EndpointDifference {
                field: EndpointField::Doorbell,
                ..
            },
            ..
        }))
    ));
    Ok(())
}
