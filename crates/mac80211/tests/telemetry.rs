// SPDX-License-Identifier: GPL-2.0-only
//! Flight recorder ownership, loss, clock and interchange regressions.

use core::num::NonZeroU64;
use wireless_mac80211::{telemetry::*, tx_scheduler::Ac};

fn stamp(ticks: u64) -> Stamp {
    Stamp {
        clock: Clock {
            domain: NonZeroU64::MIN,
            hz: NonZeroU64::new(1_000_000).unwrap_or(NonZeroU64::MIN),
        },
        ticks,
    }
}

const fn scope() -> Scope {
    Scope {
        device: NonZeroU64::MIN,
        radio: NonZeroU64::MIN,
        interface: NonZeroU64::new(3),
        link: NonZeroU64::new(4),
        peer: NonZeroU64::new(5),
    }
}

fn sample(ticks: u64, event: Event) -> Sample {
    Sample {
        at: stamp(ticks),
        scope: scope(),
        event,
    }
}

fn record(ticks: u64) -> Sample {
    sample(ticks, Event::RxDelivered { bytes: 42 })
}

#[test]
fn ring_matches_bounded_reference_for_all_small_capacities() -> Result<(), String> {
    use std::collections::VecDeque;
    for capacity in 1..=16 {
        let mut recorder =
            Recorder::new(NonZeroU64::MIN, vec![None; capacity]).map_err(|e| format!("{e:?}"))?;
        let mut expected = VecDeque::new();
        let mut overwritten = 0;
        let mut drained = 0;
        for tick in 1..=8192 {
            if tick % 5 == 0 || tick % 7 == 0 {
                let actual = recorder
                    .pop()
                    .map(|r| (r.sequence.get(), r.sample.at.ticks));
                let next = expected.pop_front();
                assert_eq!(actual, next);
                drained += u64::from(next.is_some());
            }
            if expected.len() == capacity {
                expected.pop_front();
                overwritten += 1;
            }
            let sequence = recorder
                .record(record(tick))
                .map_err(|e| format!("{e:?}"))?
                .get();
            expected.push_back((tick, tick));
            assert_eq!(sequence, tick);
            assert_eq!(
                recorder.stats(),
                Stats {
                    recorded: tick,
                    overwritten,
                    drained,
                    retained: expected.len()
                }
            );
        }
        let mut recorder = recorder
            .into_empty()
            .err()
            .ok_or("lost retained recorder")?;
        while let Some(next) = expected.pop_front() {
            assert_eq!(
                recorder
                    .pop()
                    .map(|r| (r.sequence.get(), r.sample.at.ticks)),
                Some(next)
            );
        }
        assert_eq!(recorder.pop(), None);
        let slots = recorder.into_empty().map_err(|e| format!("{e:?}"))?;
        assert!(slots.iter().all(Option::is_none));
    }
    Ok(())
}

#[test]
fn arena_relocation_and_rejection_preserve_storage() -> Result<(), String> {
    let arena = vec![None; 4];
    let ptr = arena.as_ptr();
    let mut recorder = Recorder::new(NonZeroU64::MIN, arena).map_err(|e| format!("{e:?}"))?;
    recorder.record(record(1)).map_err(|e| format!("{e:?}"))?;
    let mut moved = recorder;
    let retained = moved.pop().ok_or("missing record")?;
    let mut slots = moved.into_empty().map_err(|e| format!("{e:?}"))?;
    assert_eq!(slots.as_ptr(), ptr);
    slots[2] = Some(retained);
    let (error, slots) = Recorder::new(NonZeroU64::MIN, slots)
        .err()
        .ok_or("accepted occupied storage")?;
    assert_eq!(error, Error::Storage);
    assert_eq!(slots.as_ptr(), ptr);
    assert_eq!(slots[2], Some(retained));
    assert!(Recorder::new(NonZeroU64::MIN, Vec::new()).is_err());
    Ok(())
}

#[test]
fn exact_clock_and_wrap_rules() {
    assert_eq!(stamp(2).elapsed_ns(stamp(u64::MAX - 2)), Some(5_000));
    assert_eq!(stamp(1).elapsed_ns(stamp(2)), None);
    assert_eq!(stamp(1 << 63).elapsed_ns(stamp(0)), None);
    let other = Stamp {
        clock: Clock {
            domain: NonZeroU64::MAX,
            ..stamp(0).clock
        },
        ticks: 2,
    };
    assert_eq!(other.elapsed_ns(stamp(1)), None);
    let changed = Stamp {
        clock: Clock {
            hz: NonZeroU64::MAX,
            ..stamp(0).clock
        },
        ticks: 2,
    };
    assert_eq!(changed.elapsed_ns(stamp(1)), None);
    assert_eq!(stamp(u64::MAX / 2).elapsed_ns(stamp(0)), None); // ns overflow
}

fn check_roundtrip(event: Event) {
    let record = Record {
        stream: NonZeroU64::MAX,
        sequence: NonZeroU64::MIN,
        sample: sample(u64::MAX, event),
    };
    let words = record.words();
    assert_eq!(Record::from_words(words), Ok(record));
    let mut corrupt = words;
    corrupt[10] ^= 2_u64 << 32;
    assert_eq!(Record::from_words(corrupt), Err(Error::Encoding));
    corrupt = words;
    corrupt[0] = 0;
    assert_eq!(Record::from_words(corrupt), Err(Error::Encoding));
}

#[test]
fn every_event_preserves_optional_zero_and_maxima() {
    for unit in [Unit::Packet, Unit::Aggregate] {
        let owner = Owner {
            id: NonZeroU64::MAX,
            unit,
        };
        for optional in [None, Some(0), Some(u32::MAX)] {
            check_roundtrip(Event::Submit {
                owner,
                bytes: u32::MAX,
                descriptors: optional,
            });
            check_roundtrip(Event::DmaComplete {
                owner,
                count: u32::MAX,
            });
            check_roundtrip(Event::TokenFree { owner, count: 1 });
            for outcome in [
                Outcome::Acked,
                Outcome::Failed,
                Outcome::Unknown,
                Outcome::Fenced,
            ] {
                check_roundtrip(Event::Terminal {
                    owner,
                    outcome,
                    acked_bytes: optional,
                    airtime_us: optional,
                });
            }
            for queue in [
                Queue::Txq,
                Queue::Dma,
                Queue::Token,
                Queue::RxPosted,
                Queue::RxPending,
            ] {
                check_roundtrip(Event::Occupancy {
                    queue,
                    id: u32::MAX,
                    used: 0,
                    capacity: optional,
                });
            }
        }
    }
    for activity in [
        Activity::Scan,
        Activity::RuntimePm,
        Activity::FirmwarePm,
        Activity::Residency,
        Activity::Pcie,
        Activity::PeerPs,
        Activity::Measurement,
    ] {
        check_roundtrip(Event::State {
            activity,
            id: u64::MAX,
            state: u32::MAX,
            detail: 0,
        });
    }
    for stage in [Stage::Dma, Stage::Token, Stage::Terminal] {
        check_roundtrip(Event::CompletionBatch {
            stage,
            id: 0,
            count: u32::MAX,
            detail: 0,
        });
    }
    for ac in Ac::ALL {
        check_roundtrip(Event::Airtime {
            ac,
            pending_us: u64::MAX,
            tx_us: 0,
            rx_us: 42,
        });
    }
    for event in [
        Event::RxDelivered { bytes: u32::MAX },
        Event::Irq {
            vector: 0,
            cause: u64::MAX,
        },
        Event::Poll {
            queue: 0,
            work: u32::MAX,
            budget: 0,
            duration_ns: Some(u64::MAX),
        },
        Event::Correlation {
            other: stamp(0),
            uncertainty_ns: u64::MAX,
        },
    ] {
        check_roundtrip(event);
    }
}

#[test]
fn canonical_decode_rejects_noncanonical_words() {
    // Independently constructed valid v1 RX record, rather than asking
    // the encoder under test which input the decoder should accept.
    let valid = [
        1,
        1,
        1,
        1_000_000,
        0,
        1,
        1,
        3,
        4,
        5,
        0x1_0000_0005,
        42,
        0,
        0,
        0,
        0,
    ];
    assert_eq!(
        Record::from_words(valid),
        Ok(Record {
            stream: NonZeroU64::MIN,
            sequence: NonZeroU64::MIN,
            sample: record(0),
        })
    );
    for (index, bad) in [
        (0, 0),
        (1, 0),
        (2, 0),
        (3, 0),
        (5, 0),
        (6, 0),
        (10, 0),
        (11, u64::MAX),
        (15, 1),
    ] {
        let mut words = valid;
        words[index] = bad;
        assert_eq!(Record::from_words(words), Err(Error::Encoding));
    }
}

#[test]
fn binary_export_snapshot_is_canonical_and_includes_tail_loss() -> Result<(), String> {
    let mut recorder =
        Recorder::new(NonZeroU64::MIN, vec![None; 1]).map_err(|e| format!("{e:?}"))?;
    for tick in 1..=4 {
        recorder
            .record(record(tick))
            .map_err(|e| format!("{e:?}"))?;
    }
    let expected_snapshot = Export::Snapshot {
        stream: NonZeroU64::MIN,
        stats: Stats {
            recorded: 4,
            overwritten: 3,
            drained: 0,
            retained: 1,
        },
    };
    let expected_observation = Export::Record(Record {
        stream: NonZeroU64::MIN,
        sequence: NonZeroU64::new(4).ok_or("sequence")?,
        sample: record(4),
    });
    let snapshot_words = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1_0000_0000, 4, 3, 0, 1, 0];
    let observation_words = [
        1,
        4,
        1,
        1_000_000,
        4,
        1,
        1,
        3,
        4,
        5,
        0x1_0000_0005,
        42,
        0,
        0,
        0,
        0,
    ];
    let snapshot = recorder.snapshot();
    assert_eq!(snapshot, expected_snapshot);
    assert_eq!(
        Export::Record(recorder.pop().ok_or("missing retained observation")?),
        expected_observation
    );
    for (expected, words) in [
        (expected_snapshot, snapshot_words),
        (expected_observation, observation_words),
    ] {
        let bytes: [u8; ENCODED_LEN] = words
            .into_iter()
            .flat_map(u64::to_le_bytes)
            .collect::<Vec<_>>()
            .try_into()
            .map_err(|_| "frame length")?;
        assert_eq!(expected.encode_le(), Ok(bytes));
        assert_eq!(Export::from_le_bytes(&bytes), Ok(expected));
    }
    let mut invalid = expected_snapshot
        .encode_le()
        .map_err(|e| format!("{e:?}"))?;
    invalid[16] = 1; // reserved word on loss snapshots
    assert_eq!(Export::from_le_bytes(&invalid), Err(Error::Encoding));
    let impossible = Export::Snapshot {
        stream: NonZeroU64::MIN,
        stats: Stats {
            recorded: 2,
            overwritten: 3,
            drained: 0,
            retained: 0,
        },
    };
    assert_eq!(impossible.encode_le(), Err(Error::Encoding));
    assert_eq!(
        Export::from_le_bytes(&[0; ENCODED_LEN]),
        Err(Error::Encoding)
    );
    Ok(())
}

#[test]
fn diagnostic_export_preserves_original_words_and_rejects_noncanonical_data() -> Result<(), String>
{
    let catalog = core::num::NonZeroU16::new(0x1001).ok_or("catalog")?;
    let diagnostic =
        FirmwareDiagnostic::new(catalog, 6655, 0x9d, 24, 0x00ff_ffff, &[1, 2, 3, u32::MAX])
            .map_err(|e| format!("{e:?}"))?;
    let record = Record {
        stream: NonZeroU64::MIN,
        sequence: NonZeroU64::MIN,
        sample: sample(42, Event::FirmwareDiagnostic(diagnostic)),
    };
    let words = record.words();
    assert_eq!(
        &words[10..],
        &[
            0x1_0000_000d,
            0x0418_009d_19ff_1001,
            0x00ff_ffff,
            0x0000_0002_0000_0001,
            0xffff_ffff_0000_0003,
            0
        ]
    );
    assert_eq!(Record::from_words(words), Ok(record));
    for (index, bad) in [(11, words[11] | (0x80_u64 << 56)), (12, 1 << 24), (15, 1)] {
        let mut corrupted = words;
        corrupted[index] = bad;
        assert_eq!(Record::from_words(corrupted), Err(Error::Encoding));
    }
    let drop = Record {
        sample: sample(
            43,
            Event::FirmwareDiagnosticBatch {
                catalog,
                dropped: u32::MAX,
            },
        ),
        ..record
    };
    assert_eq!(Record::from_words(drop.words()), Ok(drop));
    Ok(())
}
