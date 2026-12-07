// SPDX-License-Identifier: GPL-2.0-only

use super::{
    alignment::{Alignment, Duration},
    analysis::{self, Log, StateKey, StatePoint},
    legacy, parse, report,
};
use std::{io::Cursor, num::NonZeroU64};
use wireless_mac80211::telemetry::{
    Activity, Clock, Event, Outcome, Owner, Record, Sample, Scope, Stage, Stamp, Stats, Unit,
};

const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(value) => value,
        None => NonZeroU64::MIN,
    }
}

const fn clock(domain: u64, hz: u64) -> Clock {
    Clock {
        domain: nz(domain),
        hz: nz(hz),
    }
}

const fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: clock(1, 1_000_000_000),
        ticks,
    }
}

const fn scope(link: u64) -> Scope {
    Scope {
        device: nz(1),
        radio: nz(2),
        interface: Some(nz(3)),
        link: Some(nz(link)),
        peer: Some(nz(4)),
    }
}

const PACKET: Owner = Owner {
    id: nz(7),
    unit: Unit::Packet,
};
const AGGREGATE: Owner = Owner {
    id: nz(7),
    unit: Unit::Aggregate,
};

const fn record(stream: u64, sequence: u64, at: Stamp, scope: Scope, event: Event) -> Record {
    Record {
        stream: nz(stream),
        sequence: nz(sequence),
        sample: Sample { at, scope, event },
    }
}

fn add(
    log: &mut Log,
    stream: u64,
    sequence: u64,
    tick: u64,
    link: u64,
    event: Event,
) -> Result<(), &'static str> {
    log.insert(record(stream, sequence, stamp(tick), scope(link), event))
}

#[test]
fn separate_packet_aggregate_and_dma_token_terminal_stages() -> Result<(), &'static str> {
    let mut log = Log::default();
    let submission = Event::Submit {
        owner: PACKET,
        bytes: 1500,
        descriptors: Some(2),
    };
    // Export can be grouped by producer, with terminal observed before the
    // submit stream arrives in the offline replay file.
    let terminal = Event::Terminal {
        owner: PACKET,
        outcome: Outcome::Acked,
        acked_bytes: Some(1500),
        airtime_us: Some(50),
    };
    add(&mut log, 2, 1, 40, 6, terminal)?;
    add(&mut log, 2, 1, 40, 6, terminal)?; // repeated export, not another packet
    add(&mut log, 1, 1, 10, 5, submission)?;
    add(
        &mut log,
        2,
        2,
        20,
        6,
        Event::DmaComplete {
            owner: PACKET,
            count: 1,
        },
    )?;
    add(
        &mut log,
        2,
        3,
        21,
        6,
        Event::DmaComplete {
            owner: PACKET,
            count: 1,
        },
    )?;
    add(
        &mut log,
        2,
        4,
        30,
        6,
        Event::TokenFree {
            owner: PACKET,
            count: 2,
        },
    )?;
    add(
        &mut log,
        1,
        2,
        10,
        5,
        Event::Submit {
            owner: AGGREGATE,
            bytes: 1500,
            descriptors: None,
        },
    )?;
    add(
        &mut log,
        2,
        5,
        40,
        6,
        Event::Terminal {
            owner: AGGREGATE,
            outcome: Outcome::Acked,
            acked_bytes: Some(1500),
            airtime_us: Some(50),
        },
    )?;
    add(&mut log, 3, 1, 50, 6, Event::RxDelivered { bytes: 1200 })?;
    add(
        &mut log,
        3,
        2,
        60,
        6,
        Event::CompletionBatch {
            stage: Stage::Token,
            id: 1,
            count: 10,
            detail: 0,
        },
    )?;
    let result = analysis::analyze(&log);
    assert_eq!(log.duplicate, 1);
    assert_eq!(result.owner_count, 2);
    assert_eq!(result.missing_terminal, 0);
    for (stage, times) in [
        (Stage::Dma, &[10, 11][..]),
        (Stage::Token, &[20][..]),
        (Stage::Terminal, &[30][..]),
    ] {
        assert_eq!(
            result
                .latency
                .get(&(Unit::Packet, stage))
                .ok_or("missing latency")?
                .exact,
            times
        );
    }
    let link = result
        .links
        .get(&(scope(6).per_link(), stamp(0).clock))
        .ok_or("missing link")?;
    assert_eq!(
        (link.tx_bytes, link.rx_bytes, link.airtime_us),
        (1500, 1200, 50)
    );
    assert_eq!(
        result
            .links
            .get(&(scope(5).per_link(), stamp(0).clock))
            .ok_or("missing original link")?
            .tx_bytes,
        0
    );
    assert!(
        result
            .cadence
            .iter()
            .any(|(key, value)| key.unit.is_none() && value.units == 10)
    );
    assert_eq!(result.cadence.values().filter(|v| v.units == 1).count(), 2);
    Ok(())
}

#[test]
fn lost_records_and_inconsistent_owner_evidence_are_not_inferred() -> Result<(), &'static str> {
    let mut log = Log::default();
    add(
        &mut log,
        1,
        3,
        10,
        5,
        Event::Submit {
            owner: PACKET,
            bytes: 100,
            descriptors: Some(1),
        },
    )?;
    add(
        &mut log,
        1,
        5,
        20,
        5,
        Event::DmaComplete {
            owner: PACKET,
            count: 2,
        },
    )?;
    add(
        &mut log,
        1,
        6,
        30,
        5,
        Event::Terminal {
            owner: PACKET,
            outcome: Outcome::Acked,
            acked_bytes: Some(100),
            airtime_us: None,
        },
    )?;
    add(
        &mut log,
        2,
        1,
        10,
        5,
        Event::TokenFree {
            owner: AGGREGATE,
            count: 1,
        },
    )?;
    log.snapshot(
        nz(1),
        Stats {
            recorded: 8,
            overwritten: 3,
            drained: 3,
            retained: 2,
        },
    )?;
    let loss = log.loss();
    let stream = loss.get(&nz(1)).ok_or("stream")?;
    assert_eq!(
        (
            stream.observed,
            stream.missing,
            stream.overwritten,
            stream.retained
        ),
        (3, 5, Some(3), Some(2))
    );
    let result = analysis::analyze(&log);
    assert_eq!(result.inconsistent_owners, 1);
    assert_eq!(result.missing_submit, 1);
    assert_eq!(result.missing_terminal, 1);
    assert!(result.latency.is_empty());
    assert_eq!(result.links.values().map(|l| l.tx_bytes).sum::<u128>(), 0);
    assert!(add(&mut log, 1, 3, 10, 5, Event::RxDelivered { bytes: 1 }).is_err());
    assert!(
        log.snapshot(
            nz(1),
            Stats {
                recorded: 10,
                overwritten: 3,
                drained: 3,
                retained: 2
            }
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn clock_interpolation_is_bounded_and_separate() {
    let mut alignment = Alignment::default();
    let firmware = |ticks| Stamp {
        clock: clock(2, 1_000_000),
        ticks,
    };
    alignment.observe(stamp(0), firmware(1000), 50);
    alignment.observe(stamp(1_000_000), firmware(2000), 80);
    alignment.finish();
    assert_eq!(
        alignment.elapsed(stamp(100_000), firmware(1500)),
        Some(Duration::Interpolated {
            ns: 400_000,
            sampling_uncertainty_ns: 1081
        })
    );
    assert_eq!(
        alignment.elapsed(firmware(1100), stamp(500_000)),
        Some(Duration::Interpolated {
            ns: 400_000,
            sampling_uncertainty_ns: 1081
        })
    );
    assert_eq!(alignment.elapsed(stamp(100), firmware(2001)), None);
    assert_eq!(
        alignment.elapsed(stamp(1), stamp(5)),
        Some(Duration::Exact(4))
    );
    assert_eq!(alignment.elapsed(stamp(10), stamp(5)), None);

    let mut conflict = Alignment::default();
    conflict.observe(stamp(0), firmware(1000), 0);
    conflict.observe(stamp(0), firmware(1001), 0);
    conflict.finish();
    assert!(conflict.rejected() > 0);
    assert_eq!(conflict.elapsed(stamp(0), firmware(1000)), None);
}

#[test]
fn residency_dwell_preserves_first_transition_and_correlates_scan() {
    let key = StateKey {
        scope: scope(5),
        clock: stamp(0).clock,
        activity: Activity::Residency,
        id: 1,
    };
    let mut points = [
        StatePoint {
            ticks: 10,
            state: 1,
            detail: 0,
        },
        StatePoint {
            ticks: 20,
            state: 0,
            detail: 2,
        },
        StatePoint {
            ticks: 25,
            state: 0,
            detail: 2,
        },
        StatePoint {
            ticks: 40,
            state: 1,
            detail: 0,
        },
        StatePoint {
            ticks: 50,
            state: 0,
            detail: 2,
        },
        StatePoint {
            ticks: 50,
            state: 1,
            detail: 0,
        },
    ];
    let result = report::dwell(key, &mut points, &[15, 21]);
    assert_eq!(result.transitions, 2);
    assert_eq!(result.intervals.get(&0), Some(&vec![20]));
    assert_eq!(result.preceding_scan_ns, vec![5]);
    assert_eq!(result.ambiguous, 1);
}

#[test]
fn actual_legacy_format_never_invents_packet_or_link_identity()
-> Result<(), Box<dyn std::error::Error>> {
    let input = "TRACE_CLOCK local global [mono] mono_raw\n# entries-in-buffer/entries-written: 6/8 #P:4\n\
        napi/phy1-0-1167 [000] b.... 1846.567239: mt7925_lab_absence: bss=0 tag=0 len=8 absent=0 quota=0\n\
        wpa_supplicant-407 [002] ..... 1846.704332: mt7925_lab_scan_req: seq=129 bss=0 flags=32 type=1 channels=37 first_freq=2412\n\
        kworker/u16:2-830 [002] ..... 1849.457351: api_scan_completed: phy1 aborted:0\n\
        napi/phy1-0-1167 [000] b.... 1850.567239: mt7925_lab_absence: bss=0 tag=0 len=8 absent=1 quota=2\n\
        napi/phy1-0-1167 [002] b.... 1850.715447: mt7925_lab_txfree: wcid=1 count=3 status=0\n\
        mt76-tx phy1-1171 [002] b..1. 1850.696097: mt7925_lab_txdesc: bss=0 link=1 wcid=1 pid=3 qid=4 word1=2148302849 word6=1179676 encap=0 sta=1\n";
    let (log, stats) = legacy::import(Cursor::new(input), nz(20))?;
    assert_eq!(
        (
            stats.absence,
            stats.scan_request,
            stats.scan_complete,
            stats.token_reports,
            stats.ftrace_lost
        ),
        (2, 1, 1, 1, Some(2))
    );
    assert_eq!(log.records.len(), 5);
    assert!(
        log.records
            .values()
            .all(|r| r.sample.scope.link.is_none() && r.sample.scope.peer.is_none())
    );
    let result = analysis::analyze(&log);
    assert_eq!(result.owner_count, 0);
    assert!(result.links.is_empty());
    assert!(result.cadence.values().any(|v| v.units == 3));
    assert!(legacy::import(Cursor::new(input.replace("[mono]", "[local]")), nz(20)).is_err());
    assert!(legacy::import(Cursor::new(input.replace("len=8", "len=9")), nz(20)).is_err());
    Ok(())
}

#[test]
fn replay_word_and_snapshot_input_preserve_external_records()
-> Result<(), Box<dyn std::error::Error>> {
    let original = record(
        1,
        3,
        stamp(42),
        scope(5),
        Event::RxDelivered { bytes: 1000 },
    );
    // A v1 capture supplied by an external producer; do not generate the
    // parser input with the production encoder.
    let input = "1 3 1 1000000000 42 1 2 3 5 4 4294967301 1000 0 0 0 0\n";
    let twice = format!("{input}{input}stats 1 4 2 1 1\n");
    let log = parse(Cursor::new(twice))?;
    assert_eq!(log.records.values().next(), Some(&original));
    assert_eq!(log.duplicate, 1);
    assert_eq!(log.loss().get(&nz(1)).ok_or("stream")?.missing, 3);
    let intermediate = parse(Cursor::new(format!("{input}stats 1 2 0 2 0\n")))?;
    let loss = intermediate.loss();
    let stream = loss.get(&nz(1)).ok_or("stream")?;
    assert_eq!(stream.snapshot_through, Some(2));
    assert!(!stream.tail_accounted);
    assert!(parse(Cursor::new(format!("{}99\n", input.trim_end()))).is_err());
    Ok(())
}

#[test]
fn binary_replay_keeps_loss_and_rejects_truncated_frames() -> Result<(), Box<dyn std::error::Error>>
{
    use super::parse_binary;
    let original = record(
        1,
        3,
        stamp(42),
        scope(5),
        Event::RxDelivered { bytes: 1000 },
    );
    let observed = [
        1_u64,
        3,
        1,
        1_000_000_000,
        42,
        1,
        2,
        3,
        5,
        4,
        0x1_0000_0005,
        1000,
        0,
        0,
        0,
        0,
    ];
    let snapshot = [
        1_u64,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x1_0000_0000,
        4,
        2,
        1,
        1,
        0,
    ];
    let mut bytes: Vec<u8> = observed
        .into_iter()
        .chain(snapshot)
        .flat_map(u64::to_le_bytes)
        .collect();
    let log = parse_binary(Cursor::new(&bytes))?;
    assert_eq!(log.records.values().next(), Some(&original));
    let loss = log.loss();
    let stream = loss.get(&nz(1)).ok_or("stream")?;
    assert_eq!(
        (
            stream.observed,
            stream.missing,
            stream.overwritten,
            stream.retained
        ),
        (1, 3, Some(2), Some(1))
    );
    assert!(stream.tail_accounted);
    bytes.pop();
    assert!(parse_binary(Cursor::new(bytes)).is_err());
    Ok(())
}

#[test]
fn stage_gap_without_submit_handles_reverse_and_ambiguous_clocks() -> Result<(), &'static str> {
    let mut log = Log::default();
    add(
        &mut log,
        1,
        1,
        30,
        5,
        Event::DmaComplete {
            owner: PACKET,
            count: 1,
        },
    )?;
    add(
        &mut log,
        1,
        2,
        20,
        5,
        Event::TokenFree {
            owner: PACKET,
            count: 1,
        },
    )?;
    add(
        &mut log,
        1,
        3,
        40,
        5,
        Event::Terminal {
            owner: PACKET,
            outcome: Outcome::Unknown,
            acked_bytes: None,
            airtime_us: None,
        },
    )?;
    let result = analysis::analyze(&log);
    let gap = result
        .stage_gaps
        .get(&(Unit::Packet, Stage::Dma, Stage::Token))
        .ok_or("gap")?;
    assert_eq!(gap.reversed.exact, vec![10]);
    assert!(gap.forward.exact.is_empty());
    assert_eq!(
        result
            .stage_gaps
            .get(&(Unit::Packet, Stage::Token, Stage::Terminal))
            .ok_or("gap")?
            .forward
            .exact,
        vec![20]
    );
    assert_eq!(result.missing_submit, 1);
    log.insert(record(
        2,
        1,
        Stamp {
            clock: clock(2, 1_000_000),
            ticks: 20,
        },
        scope(5),
        Event::DmaComplete {
            owner: PACKET,
            count: 1,
        },
    ))?;
    let result = analysis::analyze(&log);
    assert_eq!(
        result
            .stage_gaps
            .get(&(Unit::Packet, Stage::Dma, Stage::Token))
            .ok_or("gap")?
            .ambiguous,
        1
    );
    Ok(())
}

#[test]
fn explicit_window_counts_only_qualified_payloads_at_observed_edges() -> Result<(), &'static str> {
    let mut log = Log::default();
    let radio = Scope {
        interface: None,
        link: None,
        peer: None,
        ..scope(5)
    };
    for (sequence, ticks, state) in [(1, 200, 1), (2, 400, 0)] {
        log.insert(record(
            1,
            sequence,
            stamp(ticks),
            radio,
            Event::State {
                activity: Activity::Measurement,
                id: 8,
                state,
                detail: 0,
            },
        ))?;
    }
    for (sequence, ticks, bytes) in [(1, 199, 100), (2, 200, 200), (3, 399, 300), (4, 400, 400)] {
        add(
            &mut log,
            2,
            sequence,
            ticks,
            5,
            Event::RxDelivered { bytes },
        )?;
    }
    add(
        &mut log,
        3,
        1,
        300,
        5,
        Event::Terminal {
            owner: PACKET,
            outcome: Outcome::Acked,
            acked_bytes: Some(1000),
            airtime_us: None,
        },
    )?;
    add(
        &mut log,
        3,
        2,
        300,
        5,
        Event::Terminal {
            owner: AGGREGATE,
            outcome: Outcome::Acked,
            acked_bytes: Some(1000),
            airtime_us: None,
        },
    )?;
    let result = analysis::analyze(&log);
    let (&key, points) = result.states.iter().next().ok_or("measurement")?;
    let window = report::Window::from_points(key, points).ok_or("window")?;
    let link = result
        .links
        .get(&(scope(5).per_link(), stamp(0).clock))
        .ok_or("link")?;
    assert_eq!(window.ns, 200);
    assert_eq!(
        window.bytes(link),
        report::WindowBytes {
            tx: 1000,
            rx: 500,
            unknown_tx: 0
        }
    );
    assert!(report::Window::from_points(key, &points[..1]).is_none());
    assert!(
        report::Window::from_points(
            StateKey {
                scope: scope(5),
                ..key
            },
            points
        )
        .is_none()
    );
    Ok(())
}
