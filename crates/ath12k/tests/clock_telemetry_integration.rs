// SPDX-License-Identifier: GPL-2.0-only
//! Original direct TQM reference cross-time replay and read-only I/O contract.

use core::num::NonZeroU64;
use std::{cell::RefCell, collections::VecDeque};
use wireless_ath12k::{
    clock_telemetry::{CounterReference, Error, TqmReferenceBinding, TqmReferenceRead},
    srng_hw::{Register, Space},
    transport::BootIdentity,
};
use wireless_mac80211::{
    clock_correlation::{
        Class, Domain, Error as SharedError, Estimator, Interval, Limits, Slot, Workspace,
    },
    telemetry::{Clock, Stamp},
};

type TestResult<T = ()> = Result<T, String>;

fn checked<T, E: core::fmt::Debug>(r: Result<T, E>) -> TestResult<T> {
    r.map_err(|e| format!("{e:?}"))
}
const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(v) => v,
        None => unreachable!(),
    }
}
const HOST: Domain = Domain {
    clock: Clock {
        domain: nz(1),
        hz: nz(1_000_000_000),
    },
    class: Class::HostMonotonic(nz(2)),
};
const fn device(member: u64) -> NonZeroU64 {
    nz(10 + member)
}
const fn boot(member: u64) -> BootIdentity {
    BootIdentity {
        device: nz(20 + member),
        generation: nz(30 + member),
    }
}
const fn domain(member: u64) -> Domain {
    Domain {
        clock: Clock {
            domain: nz(40 + member),
            hz: nz(1_000_000),
        },
        class: Class::DeviceCounter {
            device: device(member),
            counter: nz(50 + member),
        },
    }
}
fn binding(member: u64) -> TestResult<TqmReferenceBinding> {
    checked(TqmReferenceBinding::new(
        boot(member),
        device(member),
        domain(member),
        HOST,
        10,
        nz(5_000),
    ))
}
const fn reading(member: u64, raw: u32, before: u64, after: u64) -> TqmReferenceRead {
    TqmReferenceRead {
        boot: boot(member),
        raw,
        before: Stamp {
            clock: HOST.clock,
            ticks: before,
        },
        after: Stamp {
            clock: HOST.clock,
            ticks: after,
        },
        resolution_raw: 10,
    }
}
fn reference(member: u64, raw: u32) -> TestResult<CounterReference> {
    let count = u64::from(raw);
    Ok(CounterReference {
        domain: domain(member),
        counts: count..=count,
        ticks_per_count: nz(1),
        // Explicit test-only bound for uncalibrated register quantization.
        residual_ns: checked(Interval::new(-1000, 1000))?,
    })
}

// Exact original register receipts  f63a56b2... and 7ad2dbff...
// Tuple (raw TQM count, host before ns, host after ns). The chosen raw
// initial coordinate is a new independent incarnation, not an assertion
// that the hardware never wrapped since physical boot.
const PHYSICAL: [[(u32, u64, u64); 6]; 2] = [
    [
        (873_194_610, 5_157_807_722_958, 5_157_807_723_583),
        (878_314_600, 5_162_927_713_378, 5_162_927_714_003),
        (882_410_570, 5_167_023_683_338, 5_167_023_683_963),
        (998_327_387, 5_282_940_500_185, 5_282_940_500_810),
        (1_003_447_391, 5_288_060_503_771, 5_288_060_504_396),
        (1_007_449_112, 5_292_062_225_023, 5_292_062_225_856),
    ],
    [
        (873_193_774, 5_157_806_888_000, 5_157_806_889_625),
        (878_313_771, 5_162_926_884_961, 5_162_926_886_753),
        (882_409_768, 5_167_022_882_046, 5_167_022_883_671),
        (998_326_573, 5_282_939_687_101, 5_282_939_688_893),
        (1_003_446_568, 5_288_059_682_604, 5_288_059_684_396),
        (1_007_542_574, 5_292_155_688_356, 5_292_155_689_981),
    ],
];

#[test]
fn direct_reference_mapping_covers_held_out_original_hardware_read_brackets() -> TestResult {
    for (member, records) in (0..2).zip(PHYSICAL) {
        let binding = binding(member)?;
        let observe = |(raw, before, after)| {
            checked(binding.observe(
                reading(member, raw, before, after),
                &reference(member, raw)?,
            ))
        };
        let first = observe(records[0])?;
        assert_eq!(first.pair.source(), domain(member));
        assert_eq!(first.pair.target(), HOST);
        assert_eq!(first.sample.target.anchor(), first.reading.before);
        assert_eq!(
            first.sample.target.ns(),
            checked(Interval::new(0, i128::from(records[0].2 - records[0].1)))?
        );
        let mut estimator = checked(Estimator::new(
            first.pair,
            first.sample.source.anchor(),
            first.sample.target.anchor(),
            Limits {
                drift_ppb: 1000,
                wander_ppb: 0,
                outliers: 0,
                min_span_ns: 120_000_000_000,
                extrapolation_ns: 0,
            },
            [Slot::EMPTY; 3],
        ))?;
        for index in [0, 3, 5] {
            checked(estimator.push(observe(records[index])?.sample))?;
        }
        let mapping = checked(estimator.fit(&mut [Workspace::EMPTY; 3]))?;
        assert_eq!(mapping.sample_count(), 3);
        // Independent, omitted original register reads inside the fitted horizon.
        for index in [1, 2, 4] {
            let held = observe(records[index])?;
            let projected = checked(mapping.project(held.sample.source))?;
            let relative = checked(projected.relative_to(held.reading.before))?;
            let upper = held.sample.target.ns().upper();
            assert!(
                relative.lower() <= upper && relative.upper() >= 0,
                "member {member} projected {relative:?} actual [0,{upper}]"
            );
        }
        // Reusing a different device's physical counter is not valid.
        let foreign = observe(records[1])?;
        assert_eq!(
            binding.observe(
                TqmReferenceRead {
                    boot: boot(1 - member),
                    ..foreign.reading
                },
                &reference(member, foreign.reading.raw)?
            ),
            Err(Error::Identity)
        );
    }
    Ok(())
}

#[test]
fn direct_reference_rejects_ambiguous_epochs_and_invalid_host_brackets() -> TestResult {
    let b = binding(0)?;
    let raw = 73;
    let base = reading(0, raw, 1_000_000, 1_001_000);
    let r = reference(0, raw)?;
    assert_eq!(
        b.observe(
            TqmReferenceRead {
                resolution_raw: 11,
                ..base
            },
            &r
        ),
        Err(Error::Counter)
    );
    assert_eq!(
        b.observe(
            TqmReferenceRead {
                resolution_raw: u32::MAX,
                ..base
            },
            &r
        ),
        Err(Error::Counter)
    );
    assert_eq!(
        b.observe(
            base,
            &CounterReference {
                domain: domain(1),
                ..r.clone()
            }
        ),
        Err(Error::Clock)
    );
    assert_eq!(
        b.observe(
            base,
            &CounterReference {
                ticks_per_count: nz(1024),
                ..r.clone()
            }
        ),
        Err(Error::Counter)
    );
    assert_eq!(
        b.observe(
            base,
            &CounterReference {
                counts: u64::from(raw)..=u64::from(raw) + (1 << 32),
                ..r
            }
        ),
        Err(Error::Correlation(SharedError::Ambiguous))
    );
    Ok(())
}

#[test]
fn direct_reference_rejects_bad_host_brackets_and_extends_wrap() -> TestResult {
    let b = binding(0)?;
    let raw = 73;
    let base = reading(0, raw, 1_000_000, 1_001_000);
    let r = reference(0, raw)?;
    assert_eq!(
        b.observe(
            TqmReferenceRead {
                after: Stamp {
                    ticks: base.before.ticks - 1,
                    ..base.after
                },
                ..base
            },
            &r
        ),
        Err(Error::Correlation(SharedError::OutOfOrder))
    );
    assert_eq!(
        b.observe(
            TqmReferenceRead {
                after: Stamp {
                    ticks: base.before.ticks + 5001,
                    ..base.after
                },
                ..base
            },
            &r
        ),
        Err(Error::Correlation(SharedError::OutsideValidity))
    );
    let wrong = Clock {
        domain: nz(99),
        ..HOST.clock
    };
    assert_eq!(
        b.observe(
            TqmReferenceRead {
                after: Stamp {
                    clock: wrong,
                    ..base.after
                },
                ..base
            },
            &r
        ),
        Err(Error::Clock)
    );
    let full = reading(0, u32::MAX, 1_000_000, 1_001_000);
    // All-ones can be a valid counter value; do not treat it like the
    // invalid register configuration read sentinel.
    assert_eq!(
        checked(b.observe(full, &reference(0, u32::MAX)?))?
            .coordinate
            .count,
        u64::from(u32::MAX)
    );
    let after_wrap = reading(0, 7, 1_100_000, 1_101_000);
    let reference = CounterReference {
        counts: (1 << 32)..=(1 << 32) + 10,
        ..reference(0, 7)?
    };
    assert_eq!(
        checked(b.observe(after_wrap, &reference))?.coordinate.count,
        (1 << 32) + 7
    );
    Ok(())
}

struct ReadIo<'a> {
    reads: VecDeque<(Register, Result<u32, &'static str>)>,
    events: &'a RefCell<Vec<&'static str>>,
}
impl ReadIo<'_> {
    fn read32(&mut self, register: Register) -> Result<u32, &'static str> {
        self.events.borrow_mut().push("read");
        let (expected, value) = self.reads.pop_front().ok_or("unexpected read")?;
        assert_eq!(register, expected);
        value
    }
}
#[test]
fn native_reference_read_brackets_the_original_fixed_register_only() -> TestResult {
    let events = RefCell::new(Vec::new());
    let mut io = ReadIo {
        reads: VecDeque::from([
            (
                Register {
                    space: Space::Device,
                    offset: 0x00a4_0168,
                },
                Ok(0xa),
            ),
            (
                Register {
                    space: Space::Device,
                    offset: 0x00a3_c4c4,
                },
                Ok(873_194_610),
            ),
        ]),
        events: &events,
    };
    let mut times = [5_157_807_722_958, 5_157_807_723_583].into_iter();
    let result = checked(TqmReferenceRead::read(
        boot(0),
        |register| io.read32(register),
        || {
            events.borrow_mut().push("host");
            Stamp {
                clock: HOST.clock,
                ticks: times.next().unwrap_or_default(),
            }
        },
    ))?;
    assert_eq!(
        result,
        reading(0, 873_194_610, 5_157_807_722_958, 5_157_807_723_583)
    );
    assert_eq!(*events.borrow(), ["read", "host", "read", "host"]);
    assert_eq!(io.reads, VecDeque::new());
    events.borrow_mut().clear();
    io.reads = VecDeque::from([
        (
            Register {
                space: Space::Device,
                offset: 0x00a4_0168,
            },
            Ok(0xa),
        ),
        (
            Register {
                space: Space::Device,
                offset: 0x00a3_c4c4,
            },
            Err("unavailable"),
        ),
    ]);
    assert_eq!(
        TqmReferenceRead::read(
            boot(0),
            |register| io.read32(register),
            || {
                events.borrow_mut().push("host");
                Stamp {
                    clock: HOST.clock,
                    ticks: 0,
                }
            }
        ),
        Err("unavailable")
    );
    assert_eq!(*events.borrow(), ["read", "host", "read"]);
    Ok(())
}

#[test]
fn device_reference_binding_cannot_be_substituted_by_a_radio_or_firmware_global_clock() {
    for source in [
        Domain {
            class: Class::WlanGlobal(device(0)),
            ..domain(0)
        },
        domain(1),
        Domain {
            clock: Clock {
                hz: nz(19_200_000),
                ..domain(0).clock
            },
            ..domain(0)
        },
    ] {
        assert_eq!(
            TqmReferenceBinding::new(boot(0), device(0), source, HOST, 10, nz(5_000)),
            Err(Error::Clock)
        );
    }
}

const BUFFER_FIELDS: [(u64, [u32; 6], u64); 4] = [
    (
        5_815_226_374_647,
        [
            0x44fc_0a00_u32,
            0x8120_2777,
            0xd9d8_433f,
            0x0f90_9267,
            0x57c4_d8d6,
            0x1080_2000,
        ],
        17,
    ),
    (
        5_820_537_242_441,
        [
            0x457c_0a00,
            0x8100_0750,
            0xdc61_c33b,
            0x01e4_6261,
            0x5815_e246,
            0x1080_2000,
        ],
        7,
    ),
    (
        5_820_733_244_316,
        [
            0x4580_0a00,
            0x8100_0752,
            0xdc7a_433b,
            0x01e4_6261,
            0x5818_dfe8,
            0x1080_2000,
        ],
        3,
    ),
    (
        5_821_341_736_442,
        [
            0x458c_0a00,
            0x8100_0758,
            0xdcc3_e33b,
            0x01e4_7261,
            0x5822_28d3,
            0x1080_2000,
        ],
        8,
    ),
];

// Original same-boot mixed capture ec4b57be...; exact QCN TQM read
// brackets at offsets 264,73688,133360. Original WBM words at
// 12024,87420,90800,100220 include three IPQ PPDU candidates in
// the QCN completion ring. Never attribute a transmitter here.
#[test]
fn original_buffer_fields_project_through_direct_reference_mapping() -> TestResult {
    use wireless_ath12k::{
        clock_telemetry::{CompletionRing, PacketEvidence, PacketField, TqmBufferBinding},
        wbm::Completion,
    };
    use wireless_mac80211::clock_correlation::CrossTime;
    let member = 1;
    let binding = binding(member)?;
    let samples = [
        (1_529_884_003, 5_814_497_117_480, 5_814_497_119_105),
        (1_535_004_969, 5_819_618_083_857, 5_819_618_085_732),
        (1_539_100_968, 5_823_714_082_318, 5_823_714_084_234),
    ];
    let observe = |(raw, before, after)| {
        checked(binding.observe(
            reading(member, raw, before, after),
            &reference(member, raw)?,
        ))
    };
    let first = observe(samples[0])?;
    let mut estimator = checked(Estimator::new(
        first.pair,
        first.sample.source.anchor(),
        first.sample.target.anchor(),
        Limits {
            drift_ppb: 1000,
            wander_ppb: 0,
            outliers: 0,
            min_span_ns: 1_000_000_000,
            extrapolation_ns: 0,
        },
        [Slot::EMPTY; 3],
    ))?;
    for sample in samples {
        checked(estimator.push(observe(sample)?.sample))?;
    }
    let mapping = checked(estimator.fit(&mut [Workspace::EMPTY; 3]))?;
    let ring = checked(CompletionRing::new(boot(member), 128))?;
    let buffer = checked(TqmBufferBinding::new(
        binding,
        ring,
        nz(1024),
        checked(Interval::new(0, 1_023_999))?,
    ))?;
    for (arrival, words, age_counts) in BUFFER_FIELDS {
        // Original observer retains words2..7, not DMA addresses.
        let mut bytes = [0; 32];
        for (chunk, word) in bytes[8..].as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *chunk = word.to_le_bytes();
        }
        let entry = checked(Completion::parse(&bytes))?;
        let field = PacketField::TqmBufferTimestamp;
        let evidence =
            PacketEvidence::tqm(ring, entry, field).ok_or("original WBM buffer field")?;
        let host_event = Stamp {
            clock: HOST.clock,
            ticks: arrival,
        };
        let now = checked(mapping.project_back(CrossTime::point(host_event)))?;
        let [lo, hi] = checked(now.tick_bounds())?;
        // Explicit test-only hypotheses: buffer age <100ms, 1024-us
        // bin anchored at the floor of this reference counter. Actual
        // event-time semantics and lifetime still require qualification.
        let observation = checked(buffer.observe(
            evidence,
            &mapping,
            CrossTime::point(host_event),
            checked(Interval::new(0, 100_000_000))?,
        ))?;
        assert_eq!(
            observation.coordinate().count,
            evidence.raw() + 2 * (1 << 19)
        );
        assert_eq!(lo.ticks / 1024 - observation.coordinate().count, age_counts);
        assert_eq!(hi.ticks / 1024 - observation.coordinate().count, age_counts);
        let projected = checked(observation.project(&mapping))?;
        assert!(
            checked(projected.relative_to(host_event))?
                .contains(-i128::from(age_counts) * 1_024_000)
        );
        assert_eq!(observation.evidence(), evidence);
    }
    Ok(())
}

fn tracker_policy() -> TestResult<wireless_ath12k::clock_telemetry::TqmReferencePolicy> {
    Ok(wireless_ath12k::clock_telemetry::TqmReferencePolicy {
        rate_error_ppb: 1000,
        max_gap_ns: nz(150_000_000_000),
        residual_ns: checked(Interval::new(-1000, 1000))?,
    })
}

#[test]
fn live_tracker_admits_original_reads_without_external_wrap_estimates() -> TestResult {
    use wireless_ath12k::clock_telemetry::TqmReferenceTracker;
    for (member, records) in (0..2).zip(PHYSICAL) {
        let limits = Limits {
            drift_ppb: 1000,
            wander_ppb: 0,
            outliers: 0,
            min_span_ns: 120_000_000_000,
            extrapolation_ns: 0,
        };
        let (raw, before, after) = records[0];
        let mut tracker = checked(TqmReferenceTracker::new(
            binding(member)?,
            reading(member, raw, before, after),
            tracker_policy()?,
            limits,
            [Slot::EMPTY; 6],
        ))?;
        for (raw, before, after) in records.into_iter().skip(1) {
            let read = reading(member, raw, before, after);
            let accepted = checked(tracker.push(read))?.ok_or("missing independent read")?;
            assert_eq!(accepted.coordinate.count, u64::from(raw));
            assert_eq!(checked(tracker.push(read))?, None);
        }
        assert_eq!(tracker.len(), 6);
        let mapping = checked(tracker.fit(&mut [Workspace::EMPTY; 15]))?;
        assert!(mapping.drift_ppb().contains(0));
    }
    Ok(())
}

#[test]
fn tracker_extends_multiple_wraps_and_rejects_repeated_count_slack() -> TestResult {
    use wireless_ath12k::clock_telemetry::{TqmReferencePolicy, TqmReferenceTracker};
    let policy = TqmReferencePolicy {
        rate_error_ppb: 0,
        max_gap_ns: nz(10_000_000_000_000),
        residual_ns: checked(Interval::new(-1000, 1000))?,
    };
    let limits = Limits {
        drift_ppb: 0,
        wander_ppb: 0,
        outliers: 0,
        min_span_ns: 1,
        extrapolation_ns: 0,
    };
    let start = 1_000_000;
    let mut tracker = checked(TqmReferenceTracker::new(
        binding(0)?,
        reading(0, 100, start, start),
        policy,
        limits,
        [Slot::EMPTY; 3],
    ))?;
    assert_eq!(
        checked(tracker.push(reading(0, 100, start + 1000, start + 1000)))?,
        None
    );
    assert_eq!(
        checked(tracker.push(reading(0, 100, start + 2000, start + 2000)))?,
        None
    );
    assert_eq!(
        tracker.push(reading(0, 100, start + 3000, start + 3000)),
        Err(Error::Correlation(SharedError::OutsideValidity))
    );
    // A repeat has updated chronological ordering, but not the
    // independent timing anchor. The oldest bracket alone permits
    // count104 at t+2001ns; the latest same-count bracket excludes it.
    assert_eq!(
        tracker.push(reading(0, 100, start + 1500, start + 1500)),
        Err(Error::Correlation(SharedError::OutOfOrder))
    );
    assert_eq!(
        tracker.push(reading(0, 104, start + 2001, start + 2001)),
        Err(Error::Correlation(SharedError::OutsideValidity))
    );
    assert_eq!(tracker.len(), 1);
    assert_eq!(tracker.last_count(), 100);
    assert_eq!(
        checked(tracker.push(reading(0, 100, start + 2000, start + 2000)))?,
        None
    );
    let advance = 2 * (1_u64 << 32) + 7;
    let timestamp = start + advance * 1000;
    let read = reading(0, 107, timestamp, timestamp);
    assert_eq!(
        checked(tracker.push(read))?
            .ok_or("multiple wraps")?
            .coordinate
            .count,
        100 + advance
    );
    assert_eq!(tracker.len(), 2);
    assert_eq!(tracker.last_count(), 100 + advance);
    assert_eq!(
        tracker.push(reading(1, 108, timestamp + 1000, timestamp + 1000)),
        Err(Error::Identity)
    );
    assert_eq!(
        tracker.push(reading(0, 106, timestamp + 1000, timestamp + 1000)),
        Err(Error::Correlation(SharedError::OutsideValidity))
    );
    assert_eq!(
        tracker.push(reading(0, 107, timestamp - 1000, timestamp - 1000)),
        Err(Error::Correlation(SharedError::OutOfOrder))
    );
    assert_eq!(tracker.last_count(), 100 + advance);
    Ok(())
}

#[test]
fn buffer_binding_rejects_foreign_epoch_scale_and_unbounded_lifetime() -> TestResult {
    use wireless_ath12k::{
        clock_telemetry::{CompletionRing, PacketEvidence, PacketField, TqmBufferBinding},
        wbm::Completion,
    };
    use wireless_mac80211::clock_correlation::CrossTime;
    let reference = binding(1)?;
    let ring = checked(CompletionRing::new(boot(1), 128))?;
    let residual = checked(Interval::new(0, 1_023_999))?;
    let alien = checked(CompletionRing::new(boot(0), 128))?;
    assert_eq!(
        TqmBufferBinding::new(reference, alien, nz(1024), residual),
        Err(Error::Identity)
    );
    for scale in [3, 8193, u64::MAX] {
        assert_eq!(
            TqmBufferBinding::new(reference, ring, nz(scale), residual),
            Err(Error::Counter)
        );
    }
    let buffer = checked(TqmBufferBinding::new(reference, ring, nz(1024), residual))?;
    let domain = domain(1);
    let source = Stamp {
        clock: domain.clock,
        ticks: 1_000_000_000,
    };
    let target = Stamp {
        clock: HOST.clock,
        ticks: 2_000_000_000_000,
    };
    let mut est = checked(Estimator::new(
        reference.pair(),
        source,
        target,
        Limits {
            drift_ppb: 0,
            wander_ppb: 0,
            outliers: 0,
            min_span_ns: 1,
            extrapolation_ns: 0,
        },
        [Slot::EMPTY; 2],
    ))?;
    checked(
        est.push(wireless_mac80211::clock_correlation::Sample::point(
            source, target, 0, 0,
        )),
    )?;
    checked(
        est.push(wireless_mac80211::clock_correlation::Sample::point(
            Stamp {
                ticks: source.ticks + 1_000_000_000,
                ..source
            },
            Stamp {
                ticks: target.ticks + 1_000_000_000_000,
                ..target
            },
            0,
            0,
        )),
    )?;
    let map = checked(est.fit(&mut [Workspace::EMPTY; 2]))?;
    let (_, words, _) = BUFFER_FIELDS[0];
    let mut bytes = [0; 32];
    for (chunk, word) in bytes[8..].as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    let entry = checked(Completion::parse(&bytes))?;
    let field = PacketField::TqmBufferTimestamp;
    let evidence = PacketEvidence::tqm(ring, entry, field).ok_or("buffer timestamp")?;
    let foreign = PacketEvidence::tqm(alien, entry, field).ok_or("foreign timestamp")?;
    let rate = PacketEvidence::tqm(ring, entry, PacketField::TqmRateTsf).ok_or("rate timestamp")?;
    let arrival = CrossTime::point(Stamp {
        ticks: target.ticks + 900_000_000_000,
        ..target
    });
    let lifetime = checked(Interval::new(0, 800_000_000_000))?;
    assert_eq!(
        buffer.observe(foreign, &map, arrival, lifetime),
        Err(Error::Identity)
    );
    assert_eq!(
        buffer.observe(rate, &map, arrival, lifetime),
        Err(Error::Packet)
    );
    assert_eq!(
        buffer.observe(evidence, &map, arrival, checked(Interval::new(-1, 0))?),
        Err(Error::Correlation(SharedError::Invalid))
    );
    // Two full buffer periods: the exact same raw value has at least two
    // valid occurrences. A recent observation cannot choose its own wrap.
    assert_eq!(
        buffer.observe(
            evidence,
            &map,
            arrival,
            checked(Interval::new(0, 1_100_000_000_000))?
        ),
        Err(Error::Correlation(SharedError::Ambiguous))
    );
    Ok(())
}

// Same recorded stock boot 8f9239ba, original direct register payloads
// from register-first and long-baseline-2112 (37a45667...). The latter
// contains an actual later raw coordinate after a 32-bit wrap under
// the stated continuity hypothesis. No synthetic high word in input.
const LONG_BASELINE: [[(u32, u64, u64); 4]; 2] = [
    [
        (873_194_610, 5_157_807_722_958, 5_157_807_723_583),
        (2_454_144_095, 11_033_724_506_719, 11_033_724_507_302),
        (2_458_342_509, 11_037_922_920_387, 11_037_922_921_012),
        (2_463_462_504, 11_043_042_915_556, 11_043_042_916_181),
    ],
    [
        (873_193_774, 5_157_806_888_000, 5_157_806_889_625),
        (2_454_143_315, 11_033_723_728_302, 11_033_723_729_927),
        (2_458_239_275, 11_037_819_687_929, 11_037_819_689_554),
        (2_463_359_278, 11_042_939_690_431, 11_042_939_692_681),
    ],
];

#[test]
fn original_long_baseline_reference_resolves_elapsed_wrap_without_nearest_guess() -> TestResult {
    use wireless_ath12k::clock_telemetry::{TqmReferencePolicy, TqmReferenceTracker};
    // Same physical boot, separated stock captures. These continuity,
    // quantization and oscillator limits are replay assumptions, not
    // calibrated limits or proof of uninterrupted hardware operation.
    let policy = TqmReferencePolicy {
        max_gap_ns: nz(6_000_000_000_000),
        ..tracker_policy()?
    };
    let limits = Limits {
        drift_ppb: 1000,
        wander_ppb: 0,
        outliers: 0,
        min_span_ns: 5_000_000_000_000,
        extrapolation_ns: 0,
    };
    for (member, records) in (0..2).zip(LONG_BASELINE) {
        let (raw, before, after) = records[0];
        let first = reading(member, raw, before, after);
        let mut tracker = checked(TqmReferenceTracker::new(
            binding(member)?,
            first,
            policy,
            limits,
            [Slot::EMPTY; 4],
        ))?;
        let (raw, before, after) = records[1];
        let next = reading(member, raw, before, after);
        // The identical physical pair must fail if continuity expired.
        let mut short = checked(TqmReferenceTracker::new(
            binding(member)?,
            first,
            tracker_policy()?,
            limits,
            [Slot::EMPTY; 2],
        ))?;
        assert_eq!(
            short.push(next),
            Err(Error::Correlation(SharedError::OutsideValidity))
        );
        assert_eq!(short.last_count(), u64::from(first.raw));
        for (raw, before, after) in records.into_iter().skip(1) {
            let admitted = checked(tracker.push(reading(member, raw, before, after)))?
                .ok_or("missing independent physical reading")?;
            assert_eq!(admitted.coordinate.count, u64::from(raw) + (1 << 32));
        }
        assert_eq!(tracker.len(), 4);
        let mapping = checked(tracker.fit(&mut [Workspace::EMPTY; 6]))?;
        assert!(mapping.drift_ppb().contains(0));
    }
    Ok(())
}
