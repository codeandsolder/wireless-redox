// SPDX-License-Identifier: GPL-2.0-only

use core::num::{NonZeroU16, NonZeroU64};
use wireless_ath12k::{
    clock_telemetry::{
        Binding, CompletionObservation, CompletionRing, Correction, CounterCoordinate,
        CounterReference, Error, FractionalTreatment, MloOffset, OffsetEncoding, OffsetFormat,
        OffsetSense, OffsetTracker, OffsetWordOrder, Origin, PacketBinding, PacketEvidence,
        PacketField, PacketSource, ReceivedOffset, ReceivedSnapshot, Selector, Snapshot,
        SnapshotBinding, SnapshotCounters, SnapshotMeasurement, SnapshotMode, SnapshotRoute,
        SnapshotSelectors,
    },
    htc::Endpoint,
    htt,
    monitor_telemetry::{Common, Report, Start, Timing, USERS, User},
    transport::{BootIdentity, Radio as Ingress},
    wbm::Completion,
};
use wireless_mac80211::{
    clock_correlation::{
        Boundary, Class, CrossTime, Direction, Domain, Estimator, Interval, Limits, Pair, Radio,
        Sample, Slot, Workspace,
    },
    telemetry::{Clock, Stamp},
};

type TestResult<T = ()> = Result<T, String>;

fn checked<T, E: core::fmt::Debug>(result: Result<T, E>) -> TestResult<T> {
    result.map_err(|error| format!("{error:?}"))
}

// Independent byte fixture: pdev mask 2, chip 1, MAC 320 MHz, reserved bits set.
// The offset is -5 us only under the explicitly selected signed interpretation.
const REPORT: [u8; 32] = [
    0x28, 0xf6, 0x40, 0x01, 0x03, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xfb, 0xff, 0xff,
    0xff, 0xef, 0xbe, 0xad, 0xde, 0x34, 0x12, 0xab, 0xfe, 0x67, 0x45, 0xe3, 0xff,
];

const fn nz(value: u64) -> NonZeroU64 {
    match NonZeroU64::new(value) {
        Some(value) => value,
        None => unreachable!(),
    }
}

const fn ingress() -> Ingress {
    Ingress {
        boot: BootIdentity {
            device: nz(1),
            generation: nz(2),
        },
        firmware_pdev: 42,
    }
}

const fn radio() -> Radio {
    Radio {
        device: nz(10),
        radio: nz(11),
    }
}

const fn domains() -> (Domain, Domain) {
    (
        Domain {
            clock: Clock {
                domain: nz(20),
                hz: nz(1_000_000),
            },
            class: Class::WlanGlobal(radio().device),
        },
        Domain {
            clock: Clock {
                domain: nz(21),
                hz: nz(1_000_000),
            },
            class: Class::Tsf {
                radio: radio(),
                link: None,
            },
        },
    )
}

const fn selector() -> Selector {
    Selector {
        pdev_mask: 2,
        chip: 1,
    }
}

const fn frequency() -> NonZeroU16 {
    match NonZeroU16::new(320) {
        Some(value) => value,
        None => unreachable!(),
    }
}

const fn format() -> OffsetFormat {
    OffsetFormat {
        order: OffsetWordOrder::HighThenLow,
        encoding: OffsetEncoding::TwosComplement,
        sense: OffsetSense::LocalMinusGlobal,
    }
}

fn binding_with(format: OffsetFormat) -> TestResult<Binding> {
    let (global, local) = domains();
    checked(Binding::new(
        ingress(),
        selector(),
        frequency(),
        radio(),
        global,
        local,
        format,
    ))
}

fn binding() -> TestResult<Binding> {
    binding_with(format())
}

const fn correction() -> Correction {
    let Ok(residual_ns) = Interval::new(-250, 500) else {
        unreachable!()
    };
    Correction {
        fractional: FractionalTreatment::External,
        residual_ns,
    }
}

#[test]
fn exact_wire_order_and_raw_fields() -> TestResult {
    let report = checked(MloOffset::parse(&REPORT))?;
    assert_eq!(report.selector(), selector());
    assert_eq!(report.mac_frequency_mhz(), 320);
    assert_eq!(report.sync_global_us(), 3);
    assert_eq!(
        report.offset_us_bits(OffsetWordOrder::HighThenLow),
        u64::MAX - 4
    );
    assert_eq!(report.offset_clocks_bits(), 0xdead_beef);
    assert_eq!(report.compensation_us_bits(), 0x1234);
    assert_eq!(report.compensation_clocks_bits(), 0x2ab);
    assert_eq!(report.compensation_timer_bits(), 0xffe3_4567);
    assert_eq!(report.compensation_timer_register_bits(), 0x23_4567);
    assert_eq!(report.compensation_us(), 0x1234);
    assert_eq!(report.words()[0], 0x0140_f628);
    assert_eq!(report.words()[6..], [0xfeab_1234, 0xffe3_4567]);

    let mut negative = REPORT;
    negative[24..26].copy_from_slice(&[0xff, 0xff]);
    assert_eq!(checked(MloOffset::parse(&negative))?.compensation_us(), -1);

    let mut bytes = REPORT;
    bytes[4..20].copy_from_slice(&[
        0x78, 0x56, 0x34, 0x12, 0xef, 0xcd, 0xab, 0x90, 0x67, 0x45, 0x23, 0x01, 0xef, 0xcd, 0xab,
        0x89,
    ]);
    let report = checked(MloOffset::parse(&bytes))?;
    assert_eq!(report.sync_global_us(), 0x90ab_cdef_1234_5678);
    assert_eq!(
        report.offset_us_bits(OffsetWordOrder::HighThenLow),
        0x0123_4567_89ab_cdef
    );
    Ok(())
}

#[test]
fn malformed_messages_and_unqualified_identity() -> TestResult {
    for len in 0..REPORT.len() {
        assert_eq!(MloOffset::parse(&REPORT[..len]), Err(Error::Length));
    }
    let mut oversized = REPORT.to_vec();
    oversized.push(0);
    assert_eq!(MloOffset::parse(&oversized), Err(Error::Length));
    let mut bytes = REPORT;
    bytes[0] = 0x29;
    assert_eq!(MloOffset::parse(&bytes), Err(Error::Message));

    let b = binding()?;
    for (index, bit) in [(1, 1), (1, 4), (2, 1), (3, 1)] {
        let mut bytes = REPORT;
        bytes[index] ^= bit;
        let report = checked(MloOffset::parse(&bytes))?;
        assert_eq!(
            b.observe(
                ReceivedOffset::new(Origin::Radio(ingress()), report),
                correction()
            ),
            Err(Error::Identity)
        );
    }
    let mut reserved = REPORT;
    reserved[1] ^= 0xe0;
    checked(b.observe(
        ReceivedOffset::new(
            Origin::Radio(ingress()),
            checked(MloOffset::parse(&reserved))?,
        ),
        correction(),
    ))?;
    let foreign = Ingress {
        firmware_pdev: 43,
        ..ingress()
    };
    assert_eq!(
        b.observe(
            ReceivedOffset::new(Origin::Radio(foreign), checked(MloOffset::parse(&REPORT))?),
            correction()
        ),
        Err(Error::Identity)
    );
    let mut zero_frequency = REPORT;
    zero_frequency[2..4].fill(0);
    let report = checked(MloOffset::parse(&zero_frequency))?;
    assert_eq!(report.mac_frequency_mhz(), 0);
    assert_eq!(
        b.observe(
            ReceivedOffset::new(Origin::Radio(ingress()), report),
            correction()
        ),
        Err(Error::Identity)
    );
    let stale = Ingress {
        boot: BootIdentity {
            generation: nz(3),
            ..ingress().boot
        },
        ..ingress()
    };
    assert_eq!(
        b.observe(
            ReceivedOffset::new(Origin::Radio(stale), checked(MloOffset::parse(&REPORT))?),
            correction()
        ),
        Err(Error::Identity)
    );
    Ok(())
}

#[test]
fn qualified_signed_offset_wrap_and_error_bounds() -> TestResult {
    let report = checked(MloOffset::parse(&REPORT))?;
    let observation = checked(binding()?.observe(
        ReceivedOffset::new(Origin::Radio(ingress()), report),
        correction(),
    ))?;
    assert_eq!(observation.report, report);
    assert_eq!(observation.format, format());
    assert_eq!(observation.ingress, ingress());
    assert_eq!(observation.pair.source(), domains().0);
    assert_eq!(observation.pair.target(), domains().1);
    assert_eq!(observation.sample.source.anchor().ticks, 3);
    assert_eq!(observation.sample.target.anchor().ticks, u64::MAX - 1);
    assert_eq!(observation.sample.target.ns().lower(), -250);
    assert_eq!(observation.sample.target.ns().upper(), 500);
    let bounds = checked(observation.sample.target.tick_bounds())?;
    assert_eq!(bounds.map(|stamp| stamp.ticks), [u64::MAX - 2, u64::MAX]);

    let inverse = OffsetFormat {
        sense: OffsetSense::GlobalMinusLocal,
        ..format()
    };
    let observation = checked(binding_with(inverse)?.observe(
        ReceivedOffset::new(Origin::Radio(ingress()), report),
        correction(),
    ))?;
    assert_eq!(observation.format, inverse);
    assert_eq!(observation.sample.target.anchor().ticks, 8);
    let unsigned = OffsetFormat {
        encoding: OffsetEncoding::Unsigned,
        ..format()
    };
    assert_eq!(
        binding_with(unsigned)?.observe(
            ReceivedOffset::new(Origin::Radio(ingress()), report),
            correction()
        ),
        Err(Error::Offset)
    );

    let mut positive = REPORT;
    positive[12..20].copy_from_slice(&[0, 0, 0, 0, 7, 0, 0, 0]);
    let positive = checked(MloOffset::parse(&positive))?;
    assert_eq!(
        checked(binding_with(unsigned)?.observe(
            ReceivedOffset::new(Origin::Radio(ingress()), positive),
            correction()
        ))?
        .sample
        .target
        .anchor()
        .ticks,
        10
    );

    let mut half = REPORT;
    half[12..20].copy_from_slice(&[0, 0, 0, 0x80, 0, 0, 0, 0]);
    let half = checked(MloOffset::parse(&half))?;
    for encoding in [OffsetEncoding::Unsigned, OffsetEncoding::TwosComplement] {
        assert_eq!(
            binding_with(OffsetFormat {
                encoding,
                ..format()
            })?
            .observe(
                ReceivedOffset::new(Origin::Radio(ingress()), half),
                correction()
            ),
            Err(Error::Offset)
        );
    }
    Ok(())
}

#[test]
fn binding_rejects_foreign_clocks() {
    let (global, local) = domains();
    for invalid in [
        Domain {
            class: Class::WlanGlobal(nz(99)),
            ..global
        },
        Domain {
            class: Class::HostMonotonic(nz(10)),
            ..global
        },
        Domain {
            clock: Clock {
                hz: nz(320_000_000),
                ..global.clock
            },
            ..global
        },
    ] {
        assert_eq!(
            Binding::new(
                ingress(),
                selector(),
                frequency(),
                radio(),
                invalid,
                local,
                format()
            ),
            Err(Error::Clock)
        );
    }
    let foreign = Radio {
        radio: nz(99),
        ..radio()
    };
    let invalid = Domain {
        class: Class::Tsf {
            radio: foreign,
            link: None,
        },
        ..local
    };
    assert_eq!(
        Binding::new(
            ingress(),
            selector(),
            frequency(),
            radio(),
            global,
            invalid,
            format()
        ),
        Err(Error::Clock)
    );
    assert!(matches!(
        Binding::new(
            ingress(),
            selector(),
            frequency(),
            radio(),
            global,
            Domain {
                clock: global.clock,
                ..local
            },
            format(),
        ),
        Err(Error::Correlation(_))
    ));
}

#[test]
fn binding_rejects_invalid_wire_selectors() {
    let (global, local) = domains();
    assert_eq!(
        Binding::new(
            ingress(),
            Selector {
                chip: 4,
                ..selector()
            },
            frequency(),
            radio(),
            global,
            local,
            format()
        ),
        Err(Error::Identity)
    );
    for pdev_mask in [0, 3, 4] {
        assert_eq!(
            Binding::new(
                ingress(),
                Selector {
                    pdev_mask,
                    ..selector()
                },
                frequency(),
                radio(),
                global,
                local,
                format()
            ),
            Err(Error::Identity)
        );
    }
}

#[test]
fn typed_htt_event_rejects_nonexact_clock_reports() -> TestResult {
    let report = checked(MloOffset::parse(&REPORT))?;
    assert_eq!(
        checked(htt::Event::parse(&REPORT))?,
        htt::Event::MloOffset(report)
    );
    for len in 4..REPORT.len() {
        assert_eq!(
            htt::Event::parse(&REPORT[..len]),
            Err(htt::Error::ClockOffset(Error::Length))
        );
    }
    let mut oversized = REPORT.to_vec();
    oversized.push(0);
    assert_eq!(
        htt::Event::parse(&oversized),
        Err(htt::Error::ClockOffset(Error::Length))
    );
    Ok(())
}

const fn packet_domain() -> Domain {
    Domain {
        clock: Clock {
            domain: nz(32),
            hz: nz(320_000_000),
        },
        class: Class::PacketCounter {
            radio: radio(),
            counter: nz(33),
        },
    }
}

#[test]
fn monitor_fields_preserve_presence_identity_and_exact_full_width() -> TestResult {
    let common = Common {
        start: Some(Start {
            phy_id: 0x1234,
            channel: 1,
            frequency: 2412,
            timestamp: 0xffff_ffff_0123_4567,
            rxframe_assert_timestamp: 0x7654_3210,
        }),
        timing: Some(Timing {
            wb_timestamp: 0x1234_5678_89ab_cdef,
            duration: 123,
        }),
        ..Common::default()
    };
    let users: Box<[User; USERS]> = vec![User::default(); USERS]
        .into_boxed_slice()
        .try_into()
        .map_err(|_| "monitor user arena length")?;
    let report = Report {
        ppdu: 0xfeed_1234,
        common: &common,
        users: &users,
    };
    let phy_domain = packet_domain();
    let wb_domain = Domain {
        clock: Clock {
            domain: nz(34),
            hz: nz(1_000_000),
        },
        class: Class::PacketCounter {
            radio: radio(),
            counter: nz(35),
        },
    };
    for (field, raw, domain) in [
        (PacketField::MonitorStart, 0xffff_ffff_0123_4567, phy_domain),
        (
            PacketField::MonitorWbTimestamp,
            0x1234_5678_89ab_cdef,
            wb_domain,
        ),
    ] {
        let evidence =
            PacketEvidence::monitor(ingress(), report, field).ok_or("missing RX evidence")?;
        assert_eq!(evidence.ppdu(), 0xfeed_1234);
        assert_eq!(evidence.raw(), raw);
        assert_eq!(evidence.field(), field);
        assert_eq!(evidence.field().bits(), 64);
        assert_eq!(evidence.source(), PacketSource::Radio(ingress()));
        let b = checked(PacketBinding::new(ingress(), radio(), field, domain, nz(1)))?;
        let time = CrossTime::around(
            Stamp {
                clock: domain.clock,
                ticks: raw,
            },
            -3,
            5,
        );
        let observation =
            checked(b.qualify(evidence, Boundary::Unknown, coordinate(raw, 1), time))?;
        assert_eq!(observation.evidence, evidence);
        assert_eq!(observation.coordinate, coordinate(raw, 1));
        assert_eq!(observation.timestamp.direction(), Direction::Rx);
        assert_eq!(observation.timestamp.boundary(), Boundary::Unknown);
        assert_eq!(observation.timestamp.radio(), radio());
        assert_eq!(observation.timestamp.domain(), domain);
        assert_eq!(observation.timestamp.time(), time);
        let wrong_ticks = CrossTime::point(Stamp {
            clock: domain.clock,
            ticks: raw ^ (1 << 32),
        });
        assert_eq!(
            b.qualify(
                evidence,
                Boundary::Unknown,
                coordinate(wrong_ticks.anchor().ticks, 1),
                wrong_ticks
            ),
            Err(Error::Packet)
        );
        let other_clock = CrossTime::point(Stamp {
            clock: domains().0.clock,
            ticks: raw,
        });
        assert!(
            b.qualify(evidence, Boundary::Unknown, coordinate(raw, 1), other_clock)
                .is_err()
        );
    }
    assert_eq!(
        PacketEvidence::monitor(ingress(), report, PacketField::TqmRateTsf),
        None
    );
    Ok(())
}

#[test]
fn absent_monitor_counters_are_not_synthesized() -> TestResult {
    let absent = Common::default();
    let users: Box<[User; USERS]> = vec![User::default(); USERS]
        .into_boxed_slice()
        .try_into()
        .map_err(|_| "monitor users")?;
    let empty = Report {
        ppdu: 0xfeed_1234,
        common: &absent,
        users: &users,
    };
    for field in [
        PacketField::MonitorStart,
        PacketField::MonitorWbTimestamp,
        PacketField::MonitorRxFrameAssert,
    ] {
        assert_eq!(PacketEvidence::monitor(ingress(), empty, field), None);
    }
    Ok(())
}

fn completion(words: [u32; 8]) -> TestResult<Completion> {
    let mut bytes = [0; 32];
    for (chunk, word) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *chunk = word.to_le_bytes();
    }
    checked(Completion::parse(&bytes))
}

const fn coordinate(count: u64, ticks_per_count: u64) -> CounterCoordinate {
    CounterCoordinate {
        count,
        ticks_per_count: nz(ticks_per_count),
    }
}

fn counter_time(domain: Domain, coordinate: CounterCoordinate) -> TestResult<CrossTime> {
    Ok(CrossTime::point(Stamp {
        clock: domain.clock,
        ticks: checked(coordinate.ticks())?,
    }))
}

fn completion_fixture() -> TestResult<Completion> {
    completion([
        0,
        0,
        0,
        0x8012_3456,
        (0x4abcd << 13) | 0x17,
        1,
        0x89ab_cdef,
        0,
    ])
}

fn foreign_ring() -> TestResult<CompletionRing> {
    checked(CompletionRing::new(
        BootIdentity {
            device: nz(40),
            generation: nz(41),
        },
        128,
    ))
}

#[test]
fn completion_fields_require_original_format_and_qualified_counter_extension() -> TestResult {
    let entry = completion_fixture()?;
    let domain = packet_domain();
    let ring = foreign_ring()?;
    for (field, raw, bits) in [
        (PacketField::TqmBufferTimestamp, 0x4abcd, 19),
        (PacketField::TqmRateTsf, 0x89ab_cdef, 32),
    ] {
        let evidence = PacketEvidence::tqm(ring, entry, field).ok_or("missing TX evidence")?;
        assert_eq!(evidence.ppdu(), 0x12_3456);
        assert_eq!(evidence.raw(), raw);
        assert_eq!(evidence.field().bits(), bits);
        assert_eq!(evidence.source(), PacketSource::Completion(ring));
        assert_eq!(
            PacketBinding::new(ingress(), radio(), field, domain, nz(1)),
            Err(Error::Packet)
        );
        let coord = coordinate(0x1000_0000_0000 | raw, 1);
        let time = counter_time(domain, coord)?;
        let result = checked(CompletionObservation::qualify(
            ring, evidence, field, domain, coord, time,
        ))?;
        assert_eq!(result.evidence(), evidence);
        assert_eq!(result.domain(), domain);
        assert_eq!(result.coordinate(), coord);
        assert_eq!(result.time(), time);
        let wrong = counter_time(domain, coordinate(coord.count + 1, 1))?;
        assert_eq!(
            CompletionObservation::qualify(ring, evidence, field, domain, coord, wrong),
            Err(Error::Packet)
        );
        let foreign = counter_time(domains().0, coord)?;
        assert_eq!(
            CompletionObservation::qualify(ring, evidence, field, domain, coord, foreign),
            Err(Error::Clock)
        );
        let other_field = if field == PacketField::TqmBufferTimestamp {
            PacketField::TqmRateTsf
        } else {
            PacketField::TqmBufferTimestamp
        };
        let other = PacketEvidence::tqm(ring, entry, other_field).ok_or("other field")?;
        assert_eq!(
            CompletionObservation::qualify(ring, other, field, domain, coord, time),
            Err(Error::Packet)
        );
    }
    Ok(())
}

#[test]
fn completion_counter_rejects_other_rings_and_boots() -> TestResult {
    let entry = completion_fixture()?;
    let ring = foreign_ring()?;
    let domain = packet_domain();
    let field = PacketField::TqmBufferTimestamp;
    let coord = coordinate(0x4abcd, 1);
    let time = counter_time(domain, coord)?;
    for wrong_ring in [
        checked(CompletionRing::new(
            BootIdentity {
                generation: nz(42),
                ..ring.boot()
            },
            ring.id(),
        ))?,
        checked(CompletionRing::new(ring.boot(), 129))?,
        checked(CompletionRing::new(ingress().boot, ring.id()))?,
    ] {
        let evidence =
            PacketEvidence::tqm(wrong_ring, entry, field).ok_or("foreign ring evidence")?;
        assert_eq!(
            CompletionObservation::qualify(ring, evidence, field, domain, coord, time),
            Err(Error::Identity)
        );
    }
    Ok(())
}

#[test]
fn completion_clock_rejects_noncompletion_sources_and_invalid_fields() -> TestResult {
    let words = [
        0,
        0,
        0,
        0x8012_3456,
        (0x4abcd << 13) | 0x17,
        1,
        0x89ab_cdef,
        0,
    ];
    let ring = checked(CompletionRing::new(ingress().boot, 128))?;
    for id in [0, 1, 121, 24, 132, 133, 255] {
        assert_eq!(
            CompletionRing::new(ingress().boot, id),
            Err(Error::Identity)
        );
    }
    for (word, value) in [(2, 3), (2, 1 << 31), (3, 0x12_3456)] {
        let mut invalid = words;
        invalid[word] = value;
        let entry = completion(invalid)?;
        for field in [PacketField::TqmBufferTimestamp, PacketField::TqmRateTsf] {
            assert_eq!(PacketEvidence::tqm(ring, entry, field), None);
        }
    }
    let mut no_rate = words;
    no_rate[5] = 0;
    let entry = completion(no_rate)?;
    assert_eq!(
        PacketEvidence::tqm(ring, entry, PacketField::TqmRateTsf),
        None
    );
    assert!(PacketEvidence::tqm(ring, entry, PacketField::TqmBufferTimestamp).is_some());
    assert_eq!(
        PacketEvidence::tqm(ring, entry, PacketField::MonitorStart),
        None
    );
    let domain = packet_domain();
    let host = Domain {
        class: Class::HostMonotonic(nz(10)),
        ..domain
    };
    let evidence = PacketEvidence::tqm(ring, entry, PacketField::TqmBufferTimestamp)
        .ok_or("completion evidence")?;
    let coord = coordinate(evidence.raw(), 1);
    let time = counter_time(domain, coord)?;
    assert_eq!(
        CompletionObservation::qualify(
            ring,
            evidence,
            PacketField::TqmBufferTimestamp,
            host,
            coord,
            time
        ),
        Err(Error::Clock)
    );
    assert_eq!(
        CompletionObservation::qualify(
            ring,
            evidence,
            PacketField::MonitorStart,
            domain,
            coord,
            time
        ),
        Err(Error::Packet)
    );
    Ok(())
}

// Original #259 status-only ring captures: offsets 3336 and 76552 in
// reports.bin. Only status words 2..7 are used; address words were never
// captured and the zero values below are not cookie/ownership evidence.
#[test]
fn original_cross_member_completion_records_keep_ring_and_counter_separate() -> TestResult {
    let ring = foreign_ring()?;
    for (words, ppdu, coarse, tsf) in [
        (
            [
                0,
                0,
                0x40cc_0a00,
                0x8120_271e,
                0xb905_a33b,
                0x0f90_9267,
                0x8e8f_bf0f,
                0x1080_2000,
            ],
            0x0020_271e,
            378_925,
            0x8e8f_bf0f,
        ),
        (
            [
                0,
                0,
                0x4148_0a00,
                0x8100_2708,
                0xbb5f_233f,
                0x01e4_6261,
                0x8eda_ef73,
                0x1080_2000,
            ],
            0x2708,
            383_737,
            0x8eda_ef73,
        ),
    ] {
        let entry = completion(words)?;
        for (field, raw) in [
            (PacketField::TqmBufferTimestamp, coarse),
            (PacketField::TqmRateTsf, tsf),
        ] {
            let evidence = PacketEvidence::tqm(ring, entry, field).ok_or("original status")?;
            assert_eq!(evidence.source(), PacketSource::Completion(ring));
            assert_eq!(evidence.ppdu(), ppdu);
            assert_eq!(evidence.raw(), raw);
        }
    }
    Ok(())
}

#[test]
fn coarse_counter_projects_exactly_across_wire_wrap() -> TestResult {
    let ring = foreign_ring()?;
    let domain = Domain {
        clock: Clock {
            hz: nz(1_000_000),
            ..packet_domain().clock
        },
        ..packet_domain()
    };
    let field = PacketField::TqmBufferTimestamp;
    let mut previous = None;
    for count in [(1 << 19) - 1, 1 << 19, (1 << 19) + 1] {
        let low = (count & 0x7ffff) as u32;
        let entry = completion([0, 0, 0, 0x8012_3456, low << 13, 1, 0, 0])?;
        let evidence = PacketEvidence::tqm(ring, entry, field).ok_or("coarse wrap evidence")?;
        let coord = coordinate(count, 1024);
        let time = counter_time(domain, coord)?;
        let observation = checked(CompletionObservation::qualify(
            ring, evidence, field, domain, coord, time,
        ))?;
        if let Some(earlier) = previous {
            assert_eq!(
                observation.time().anchor().elapsed_ns(earlier),
                Some(1_024_000)
            );
        }
        previous = Some(observation.time().anchor());
        let wrong = coordinate(count + 1, 1024);
        assert_eq!(
            CompletionObservation::qualify(
                ring,
                evidence,
                field,
                domain,
                wrong,
                counter_time(domain, wrong)?
            ),
            Err(Error::Packet)
        );
        assert_eq!(
            CompletionObservation::qualify(
                ring,
                evidence,
                field,
                domain,
                coordinate(count, 1),
                time
            ),
            Err(Error::Packet)
        );
    }
    assert_eq!(coordinate(u64::MAX, 1024).ticks(), Err(Error::Offset));
    Ok(())
}

// Independent byte fixture transcribed from the recovered WMI event layout.
// Values are deliberately asymmetric, and unknown fields are nonzero.
const SNAPSHOT: [u8; 64] = [
    0x05, 0x50, 0x00, 0xab, 0x38, 0x00, 0x8b, 0x01, 0x12, 0, 0, 0, 0x78, 0x56, 0x34, 0x12, 0xef,
    0xcd, 0xab, 0x90, 0x67, 0x45, 0x23, 0x01, 0x10, 0x32, 0x54, 0x76, 0x03, 0, 0, 0, 1, 0, 0, 0,
    0x02, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x88, 0x77, 0x66, 0x55, 0x04, 0x03, 0x02,
    0x01, 0x08, 0x07, 0x06, 0x05, 0x80, 0, 0, 0,
];

#[test]
fn explicit_snapshot_preserves_raw_words_and_counter_width() -> TestResult {
    let report = checked(Snapshot::parse(&SNAPSHOT))?;
    assert_eq!(report.header().id.get(), 0x5005);
    assert_eq!(report.header().upper, 0xab);
    assert_eq!(report.vdev(), 0x12);
    assert_eq!(report.tsf_id(), 3);
    assert_eq!(report.mac_id(), 2);
    assert_eq!(report.mode(), SnapshotMode::Explicit);
    assert_eq!(
        report.counters(),
        Some(SnapshotCounters::Explicit {
            tsf: 0x90ab_cdef_1234_5678,
            qtimer: 0x7654_3210_0123_4567,
        })
    );
    assert_eq!(report.tqm_bits(), 0x0506_0708_0102_0304);
    assert_eq!(report.use_tqm_timer_bits(), 0x80);
    assert_eq!(report.tsf_id_valid_bits(), 1);
    assert_eq!(report.wlan_global_tsf_bits(), 0x5566_7788_4433_2211);
    assert_eq!(report.words()[9..11], [0x4433_2211, 0x5566_7788]);
    Ok(())
}

#[test]
fn automatic_snapshot_never_invents_high_words_or_validity() -> TestResult {
    let mut bytes = SNAPSHOT;
    bytes[40] = 1;
    let inconsistent = checked(Snapshot::parse(&bytes))?;
    assert_eq!(inconsistent.mode(), SnapshotMode::Automatic);
    assert_eq!(inconsistent.counters(), None);
    bytes[16..20].fill(0);
    bytes[24..28].fill(0);
    let automatic = checked(Snapshot::parse(&bytes))?;
    assert_eq!(
        automatic.counters(),
        Some(SnapshotCounters::Automatic {
            tsf: 0x1234_5678,
            qtimer: 0x0123_4567,
        })
    );
    assert_eq!(automatic.tqm_bits(), inconsistent.tqm_bits());
    assert_eq!(
        automatic.use_tqm_timer_bits(),
        inconsistent.use_tqm_timer_bits()
    );
    bytes[40] = 2;
    let unknown = checked(Snapshot::parse(&bytes))?;
    assert_eq!(unknown.mode(), SnapshotMode::Unknown(2));
    assert_eq!(unknown.counters(), None);
    Ok(())
}

#[test]
fn snapshot_requires_unambiguous_complete_fixed_record() {
    for len in 0..SNAPSHOT.len() {
        assert!(Snapshot::parse(&SNAPSHOT[..len]).is_err());
    }
    let mut bytes = SNAPSHOT;
    bytes[0] = 0x06;
    assert_eq!(Snapshot::parse(&bytes), Err(Error::Message));
    bytes = SNAPSHOT;
    bytes[6] = 0x8c;
    assert_eq!(Snapshot::parse(&bytes), Err(Error::Record));
    let mut duplicate = SNAPSHOT.to_vec();
    duplicate.extend_from_slice(&SNAPSHOT[4..]);
    assert_eq!(Snapshot::parse(&duplicate), Err(Error::Record));
    let mut short = SNAPSHOT[..60].to_vec();
    short[4] = 52;
    assert_eq!(Snapshot::parse(&short), Err(Error::Length));
    let mut long = SNAPSHOT.to_vec();
    long.extend_from_slice(&[0; 4]);
    long[4] = 60;
    assert_eq!(Snapshot::parse(&long), Err(Error::Length));
    let mut extra = SNAPSHOT.to_vec();
    extra.extend_from_slice(&[4, 0, 0xfe, 0, 1, 2, 3, 4]);
    assert_eq!(Snapshot::parse(&extra), Snapshot::parse(&SNAPSHOT));
    extra.push(0);
    assert!(matches!(Snapshot::parse(&extra), Err(Error::Wmi(_))));
}

fn snapshot_route() -> TestResult<SnapshotRoute> {
    Ok(SnapshotRoute {
        ingress: ingress(),
        endpoint: Endpoint::new(1).ok_or("WMI endpoint")?,
        vdev: 0x12,
        selectors: SnapshotSelectors::Explicit {
            tsf_id: 3,
            mac_id: 2,
        },
    })
}

fn snapshot_binding(route: SnapshotRoute) -> TestResult<SnapshotBinding> {
    checked(SnapshotBinding::new(
        route,
        radio(),
        domains().1,
        packet_domain(),
        nz(1),
    ))
}

fn explicit_measurement() -> SnapshotMeasurement {
    SnapshotMeasurement {
        tsf: coordinate(0x90ab_cdef_1234_5678, 1),
        qtimer: coordinate(0x7654_3210_0123_4567, 1),
        sample: Sample {
            source: CrossTime::around(
                Stamp {
                    clock: domains().1.clock,
                    ticks: 0x90ab_cdef_1234_5678,
                },
                -90,
                110,
            ),
            target: CrossTime::around(
                Stamp {
                    clock: packet_domain().clock,
                    ticks: 0x7654_3210_0123_4567,
                },
                40,
                190,
            ),
        },
    }
}

fn received_snapshot(route: SnapshotRoute, bytes: &[u8]) -> TestResult<ReceivedSnapshot> {
    Ok(ReceivedSnapshot::new(
        Origin::Radio(route.ingress),
        route.endpoint,
        checked(Snapshot::parse(bytes))?,
    ))
}

#[test]
fn explicit_snapshot_preserves_both_clock_intervals_and_full_counter_width() -> TestResult {
    let route = snapshot_route()?;
    let binding = snapshot_binding(route)?;
    let received = received_snapshot(route, &SNAPSHOT)?;
    let measurement = explicit_measurement();
    let observation = checked(binding.observe(received, measurement))?;
    assert_eq!(observation.received, received);
    assert_eq!(observation.pair.source(), domains().1);
    assert_eq!(observation.pair.target(), packet_domain());
    assert_eq!(observation.measurement, measurement);
    // Matching low words are not sufficient for an explicit full snapshot.
    for index in [0, 1] {
        let mut wrong = measurement;
        let (coordinate, time) = if index == 0 {
            (&mut wrong.tsf, &mut wrong.sample.source)
        } else {
            (&mut wrong.qtimer, &mut wrong.sample.target)
        };
        coordinate.count ^= 1 << 32;
        *time = CrossTime::point(Stamp {
            ticks: coordinate.count,
            ..time.anchor()
        });
        assert_eq!(binding.observe(received, wrong), Err(Error::Counter));
    }
    Ok(())
}

#[test]
fn snapshot_route_rejects_foreign_boot_endpoint_and_wire_selectors() -> TestResult {
    let route = snapshot_route()?;
    let binding = snapshot_binding(route)?;
    let measurement = explicit_measurement();
    let report = checked(Snapshot::parse(&SNAPSHOT))?;
    for origin in [
        Origin::Boot(route.ingress.boot),
        Origin::Radio(Ingress {
            boot: BootIdentity {
                generation: nz(3),
                ..route.ingress.boot
            },
            ..route.ingress
        }),
        Origin::Radio(Ingress {
            firmware_pdev: 43,
            ..route.ingress
        }),
    ] {
        let received = ReceivedSnapshot::new(origin, route.endpoint, report);
        assert_eq!(binding.observe(received, measurement), Err(Error::Identity));
    }
    let endpoint = Endpoint::new(2).ok_or("foreign endpoint")?;
    let received = ReceivedSnapshot::new(Origin::Radio(route.ingress), endpoint, report);
    assert_eq!(binding.observe(received, measurement), Err(Error::Identity));
    for field in [8, 28, 32, 36, 40] {
        let mut bytes = SNAPSHOT;
        bytes[field] ^= 1;
        assert_eq!(
            binding.observe(received_snapshot(route, &bytes)?, measurement),
            Err(Error::Identity)
        );
    }
    Ok(())
}

#[test]
fn snapshot_binding_requires_distinct_hardware_clock_incarnations() -> TestResult {
    let route = snapshot_route()?;
    let tsf = domains().1;
    let qtimer = packet_domain();
    let host = Domain {
        class: Class::HostMonotonic(nz(10)),
        ..qtimer
    };
    let foreign = Domain {
        class: Class::WlanGlobal(nz(99)),
        ..qtimer
    };
    let reused = Domain {
        clock: tsf.clock,
        ..qtimer
    };
    for bad in [host, foreign, tsf] {
        assert_eq!(
            SnapshotBinding::new(route, radio(), tsf, bad, nz(1)),
            Err(Error::Clock)
        );
    }
    assert_eq!(
        SnapshotBinding::new(route, radio(), tsf, reused, nz(1)),
        Err(Error::Correlation(
            wireless_mac80211::clock_correlation::Error::Clock
        ))
    );
    let wrong_rate = Domain {
        clock: Clock {
            hz: nz(2_000_000),
            ..tsf.clock
        },
        ..tsf
    };
    assert_eq!(
        SnapshotBinding::new(route, radio(), wrong_rate, qtimer, nz(1)),
        Err(Error::Clock)
    );
    assert_eq!(
        SnapshotBinding::new(
            SnapshotRoute {
                endpoint: Endpoint::CONTROL,
                ..route
            },
            radio(),
            tsf,
            qtimer,
            nz(1)
        ),
        Err(Error::Identity)
    );
    Ok(())
}

#[test]
fn snapshot_measurement_rejects_wrong_clock_scale_and_anchor() -> TestResult {
    let route = snapshot_route()?;
    let binding = snapshot_binding(route)?;
    let received = received_snapshot(route, &SNAPSHOT)?;
    let measurement = explicit_measurement();
    let mut wrong = measurement;
    wrong.sample.source = CrossTime::point(Stamp {
        clock: domains().0.clock,
        ..measurement.sample.source.anchor()
    });
    assert_eq!(binding.observe(received, wrong), Err(Error::Clock));
    wrong = measurement;
    wrong.sample.target = CrossTime::point(Stamp {
        ticks: measurement.qtimer.count + 1,
        ..measurement.sample.target.anchor()
    });
    assert_eq!(binding.observe(received, wrong), Err(Error::Counter));
    wrong = measurement;
    wrong.qtimer.ticks_per_count = nz(2);
    assert_eq!(binding.observe(received, wrong), Err(Error::Counter));
    Ok(())
}

#[test]
fn automatic_snapshot_needs_independently_extended_coordinates() -> TestResult {
    let route = SnapshotRoute {
        selectors: SnapshotSelectors::Automatic { mac_id: 2 },
        ..snapshot_route()?
    };
    let binding = snapshot_binding(route)?;
    let mut bytes = SNAPSHOT;
    bytes[40] = 1;
    let measurement = explicit_measurement();
    assert_eq!(
        binding.observe(received_snapshot(route, &bytes)?, measurement),
        Err(Error::Counter)
    );
    bytes[16..20].fill(0);
    bytes[24..28].fill(0);
    let received = received_snapshot(route, &bytes)?;
    let observation = checked(binding.observe(received, measurement))?;
    // The full count comes from the independently qualified owner, not the
    // absent high words. Preserve the original low-word constructor.
    assert_eq!(observation.measurement, measurement);
    assert_eq!(
        observation.received.snapshot().mode(),
        SnapshotMode::Automatic
    );
    bytes[12] ^= 1;
    assert_eq!(
        binding.observe(received_snapshot(route, &bytes)?, measurement),
        Err(Error::Counter)
    );
    bytes[40] = 3;
    assert_eq!(
        binding.observe(received_snapshot(route, &bytes)?, measurement),
        Err(Error::Identity)
    );
    Ok(())
}

#[test]
fn snapshot_accepts_independent_exact_counter_scale_and_rejects_reuse() -> TestResult {
    let route = SnapshotRoute {
        selectors: SnapshotSelectors::Automatic { mac_id: 2 },
        ..snapshot_route()?
    };
    let domain = packet_domain();
    let binding = checked(SnapshotBinding::new(
        route,
        radio(),
        domains().1,
        domain,
        nz(8),
    ))?;
    let mut bytes = SNAPSHOT;
    bytes[40] = 1;
    bytes[16..20].fill(0);
    bytes[24..28].fill(0);
    let received = received_snapshot(route, &bytes)?;
    let mut measurement = explicit_measurement();
    measurement.qtimer = coordinate(0x0123_4567_0123_4567, 8);
    measurement.sample.target = counter_time(domain, measurement.qtimer)?;
    let result = checked(binding.observe(received, measurement))?;
    assert_eq!(result.measurement.qtimer.count, 0x0123_4567_0123_4567);
    assert_eq!(
        result.measurement.sample.target.anchor().ticks,
        0x091a_2b38_091a_2b38
    );
    // Reusing the same clock ID with a different scale is not accepted
    // by this binding, even when the new anchor has matching raw bits.
    measurement.qtimer.ticks_per_count = nz(1);
    measurement.sample.target = counter_time(domain, measurement.qtimer)?;
    assert_eq!(binding.observe(received, measurement), Err(Error::Counter));
    Ok(())
}

#[test]
fn initialized_snapshot_selectors_depend_on_original_constructor() -> TestResult {
    let explicit = snapshot_route()?;
    let automatic = SnapshotRoute {
        selectors: SnapshotSelectors::Automatic { mac_id: 2 },
        ..explicit
    };
    let explicit_binding = snapshot_binding(explicit)?;
    let automatic_binding = snapshot_binding(automatic)?;
    let measurement = explicit_measurement();
    let mut bytes = SNAPSHOT;
    let report = checked(Snapshot::parse(&bytes))?;
    assert_eq!(report.selectors(), Some(explicit.selectors));
    assert_eq!(
        automatic_binding.observe(received_snapshot(automatic, &bytes)?, measurement),
        Err(Error::Identity)
    );
    for raw in [0_u32, 2, u32::MAX] {
        bytes[32..36].copy_from_slice(&raw.to_le_bytes());
        let report = checked(Snapshot::parse(&bytes))?;
        assert_eq!(report.tsf_id_valid_bits(), raw);
        assert_eq!(report.selectors(), None);
        assert_eq!(
            explicit_binding.observe(received_snapshot(explicit, &bytes)?, measurement),
            Err(Error::Identity)
        );
    }
    bytes[40] = 1;
    bytes[16..20].fill(0);
    bytes[24..28].fill(0);
    // Automatic producer writes neither TSF selector nor its validity.
    for raw in [0_u32, 1, 3, 0xdead_beef] {
        bytes[28..32].copy_from_slice(&raw.to_le_bytes());
        bytes[32..36].copy_from_slice(&(!raw).to_le_bytes());
        let received = received_snapshot(automatic, &bytes)?;
        assert_eq!(received.snapshot().selectors(), Some(automatic.selectors));
        assert_eq!(
            checked(automatic_binding.observe(received, measurement))?.received,
            received
        );
        assert_eq!(
            explicit_binding.observe(received, measurement),
            Err(Error::Identity)
        );
    }
    bytes[36] ^= 1;
    assert_eq!(
        automatic_binding.observe(received_snapshot(automatic, &bytes)?, measurement),
        Err(Error::Identity)
    );
    Ok(())
}

#[test]
fn reserved_chip_bits_do_not_change_the_original_two_bit_selector() -> TestResult {
    // All four high-nibble bits are reserved in the exact producer ABI.
    for chip in 0..4 {
        for reserved in 0..16 {
            let mut bytes = REPORT;
            bytes[1] = (reserved << 4) | (chip << 2) | 2;
            let report = checked(MloOffset::parse(&bytes))?;
            assert_eq!(report.selector(), Selector { chip, pdev_mask: 2 });
            assert_eq!(report.words()[0].to_le_bytes(), bytes[..4]);
        }
    }
    Ok(())
}

// Physical Wave7 WBE stock captures; see the #224 qualification record.
// Original passive-10s byte 1816; IPQ5332, arrival boottime 20089557025995 ns.
const STOCK_FIRST: [u8; 32] = [
    0x28, 0x01, 0xa0, 0x00, 0xb7, 0xf0, 0xfe, 0x1b, 0x00, 0x00, 0x00, 0x00, 0xbe, 0x04, 0x4a, 0x7f,
    0x57, 0x01, 0x00, 0x00, 0x53, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

// Original passive-repeat byte 84652; IPQ5332, arrival boottime 20225562270519 ns.
const STOCK_LAST: [u8; 32] = [
    0x28, 0x01, 0xa0, 0x00, 0x32, 0x37, 0x1a, 0x24, 0x00, 0x00, 0x00, 0x00, 0xbe, 0x04, 0x4a, 0x7f,
    0x57, 0x01, 0x00, 0x00, 0x53, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

#[test]
fn original_ipq_timing_reports_preserve_observed_counter_and_offset_words() -> TestResult {
    let first = checked(MloOffset::parse(&STOCK_FIRST))?;
    let last = checked(MloOffset::parse(&STOCK_LAST))?;
    for report in [first, last] {
        assert_eq!(
            report.selector(),
            Selector {
                pdev_mask: 1,
                chip: 0
            }
        );
        assert_eq!(report.mac_frequency_mhz(), 160);
        // The producer and host consumer declarations disagree. Preserve
        // both wire words and require an independently qualified ordering.
        assert_eq!(report.offset_words(), [0x7f4a_04be, 0x157]);
        assert_eq!(
            report.offset_us_bits(OffsetWordOrder::HighThenLow),
            0x7f4a_04be_0000_0157
        );
        assert_eq!(
            report.offset_us_bits(OffsetWordOrder::LowThenHigh),
            1_475_309_339_838
        );
        assert_eq!(report.offset_clocks_bits(), 83);
        assert_eq!(report.compensation_us_bits(), 0);
        assert_eq!(report.compensation_clocks_bits(), 0);
        assert_eq!(report.compensation_timer_bits(), 0);
    }
    assert_eq!(first.sync_global_us(), 469_692_599);
    assert_eq!(last.sync_global_us(), 605_697_842);
    assert_eq!(last.sync_global_us() - first.sync_global_us(), 136_005_243);
    Ok(())
}

#[test]
fn low_word_first_binding_reconstructs_a_positive_displacement() -> TestResult {
    let mut bytes = REPORT;
    bytes[12..20].copy_from_slice(&[7, 0, 0, 0, 0, 0, 0, 0]);
    let report = checked(MloOffset::parse(&bytes))?;
    let format = OffsetFormat {
        order: OffsetWordOrder::LowThenHigh,
        encoding: OffsetEncoding::Unsigned,
        ..format()
    };
    let observation = checked(binding_with(format)?.observe(
        ReceivedOffset::new(Origin::Radio(ingress()), report),
        correction(),
    ))?;
    assert_eq!(observation.sample.target.anchor().ticks, 10);
    assert_eq!(observation.format, format);
    // An independently qualified high-first producer with the same raw
    // words describes a different displacement, not a heuristic fallback.
    let high_first = checked(
        binding_with(OffsetFormat {
            order: OffsetWordOrder::HighThenLow,
            ..format
        })?
        .observe(
            ReceivedOffset::new(Origin::Radio(ingress()), report),
            correction(),
        ),
    )?;
    assert_eq!(high_first.sample.target.anchor().ticks, 30_064_771_075);
    Ok(())
}

// Original simultaneous beacon-monitor capture; timing record byte 5320.
const BEACON_OFFSET: [u8; 32] = [
    0x28, 0x01, 0xa0, 0x00, 0x12, 0xec, 0x58, 0x7e, 0x00, 0x00, 0x00, 0x00, 0xbe, 0x04, 0x4a, 0x7f,
    0x57, 0x01, 0x00, 0x00, 0x53, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

// Only the original header and fixed parameters were retained, no IEs.
const IPQ_BEACON: [u8; 36] = [
    0x80, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x70, 0x5a, 0x6f, 0x5a, 0xbb, 0x16,
    0x70, 0x5a, 0x6f, 0x5a, 0xbb, 0x16, 0x00, 0x0c, 0x05, 0x40, 0xa5, 0xfd, 0x57, 0x01, 0x00, 0x00,
    0x64, 0x00, 0x31, 0x04,
];

const QCN_BEACON: [u8; 36] = [
    0x80, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x4e, 0x5a, 0x6f, 0x5a, 0xbb, 0x16,
    0x4e, 0x5a, 0x6f, 0x5a, 0xbb, 0x16, 0xe0, 0x0d, 0x04, 0x60, 0xda, 0xfd, 0x57, 0x01, 0x00, 0x00,
    0x64, 0x00, 0x31, 0x00,
];

// Full original PPDU records, independently matched to captured beacon
// prefixes in the same recorded firmware epoch. No reconstructed TLVs.
fn beacon_ppdu_start(bytes: &[u8], physical: Ingress) -> TestResult<PacketEvidence> {
    use wireless_ath12k::ppdu_telemetry::{
        Profile, Report as PpduReport,
        local::{LocalReport, Route},
    };
    let report = checked(PpduReport::parse(Profile::Wave7Wbe, bytes))?;
    let local = checked(LocalReport::new(
        Route {
            radio: physical,
            wire_pdev: 1,
            mac: 0,
            local_pdev: 0,
            hardware_link: 0,
        },
        report,
    ))?
    .ok_or("beacon common")?;
    assert!(local.user_records().any(|user| user.frame_control == 0x80));
    PacketEvidence::ppdu_start(local).ok_or_else(|| "full beacon start".into())
}

const fn qcn_ingress(physical: Ingress) -> Ingress {
    Ingress {
        boot: BootIdentity {
            device: nz(99),
            ..physical.boot
        },
        firmware_pdev: physical.firmware_pdev,
    }
}

#[test]
fn observed_producer_layout_reconciles_original_beacon_timestamps() -> TestResult {
    use wireless_ieee80211::discovery::{Kind, Observation as Beacon};
    let ipq = checked(Beacon::parse(&IPQ_BEACON))?;
    let qcn = checked(Beacon::parse(&QCN_BEACON))?;
    assert_eq!(ipq.kind, Kind::Beacon);
    assert_eq!(qcn.kind, Kind::Beacon);
    assert_eq!(ipq.timestamp, 1_477_429_248_005);
    assert_eq!(qcn.timestamp, 1_477_432_729_604);
    let offset = checked(MloOffset::parse(&BEACON_OFFSET))?;
    // The independently decoded original WBE common records: byte 6712,
    // PPDU 192 (IPQ), byte 40444, PPDU 2097374 (QCN). They are not a
    // common clock: the latter already equals the transmitted TSF.
    let ipq_start = beacon_ppdu_start(
        include_bytes!("fixtures/wbe-ppdu-beacon-ipq-positive.bin"),
        ingress(),
    )?;
    let qcn_start = beacon_ppdu_start(
        include_bytes!("fixtures/wbe-ppdu-beacon-qcn-positive.bin"),
        qcn_ingress(ingress()),
    )?;
    assert_eq!(ipq_start.ppdu(), 192);
    assert_eq!(qcn_start.ppdu(), 2_097_374);
    let ipq_ppdu_start = ipq_start.raw();
    let qcn_ppdu_start = qcn_start.raw();
    assert_eq!(ipq_ppdu_start, 2_119_908_167);
    assert_eq!(qcn_ppdu_start, 1_477_432_729_604);
    assert_eq!(qcn.timestamp, qcn_ppdu_start);
    let ingress = ingress();
    let (global, local) = domains();
    let mhz = NonZeroU16::new(160).ok_or("MAC clock frequency")?;
    let format = OffsetFormat {
        order: OffsetWordOrder::LowThenHigh,
        encoding: OffsetEncoding::TwosComplement,
        sense: OffsetSense::LocalMinusGlobal,
    };
    let binding = checked(Binding::new(
        ingress,
        Selector {
            pdev_mask: 1,
            chip: 0,
        },
        mhz,
        radio(),
        global,
        local,
        format,
    ))?;
    // Test the integer anchors only. Fractional clock-tick compensation
    // and precision are not established by matching whole-us beacon TSF.
    let observed = checked(binding.observe(
        ReceivedOffset::new(Origin::Radio(ingress), offset),
        correction(),
    ))?;
    let displacement = observed
        .sample
        .target
        .anchor()
        .ticks
        .wrapping_sub(observed.sample.source.anchor().ticks);
    assert_eq!(ipq_ppdu_start.wrapping_add(displacement), ipq.timestamp);
    assert_ne!(qcn_ppdu_start.wrapping_add(displacement), qcn.timestamp);
    assert_eq!(observed.format, format);
    Ok(())
}

// Cold-boot stock receipt 2674cead: original timing payload at 6256,
// independently captured beacon prefixes; see qualification record.
const REBOOT_OFFSET: [u8; 32] = [
    0x28, 0x01, 0xa0, 0x00, 0x6c, 0x3e, 0x9c, 0x24, 0, 0, 0, 0, 0xa2, 0x62, 0xe0, 0xff, 0xff, 0xff,
    0xff, 0xff, 0x3b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const REBOOT_IPQ_BEACON: [u8; 36] = [
    0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x70, 0x5a, 0x6f, 0x5a, 0xbb, 0x16, 0x70,
    0x5a, 0x6f, 0x5a, 0xbb, 0x16, 0xf0, 0x72, 0x05, 0x80, 0x79, 0x24, 0, 0, 0, 0, 0x64, 0, 0x31,
    0x04,
];
const REBOOT_QCN_BEACON: [u8; 36] = [
    0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x4e, 0x5a, 0x6f, 0x5a, 0xbb, 0x16, 0x4e,
    0x5a, 0x6f, 0x5a, 0xbb, 0x16, 0x80, 0x75, 0x04, 0x60, 0xa8, 0x24, 0, 0, 0, 0, 0x64, 0, 0x31, 0,
];

#[test]
fn original_negative_offset_reconciles_beacons_after_cold_boot() -> TestResult {
    use wireless_ieee80211::discovery::Observation as Beacon;
    let ipq = checked(Beacon::parse(&REBOOT_IPQ_BEACON))?;
    let qcn = checked(Beacon::parse(&REBOOT_QCN_BEACON))?;
    let report = checked(MloOffset::parse(&REBOOT_OFFSET))?;
    let old = ingress();
    let new = Ingress {
        boot: BootIdentity {
            generation: nz(3),
            ..old.boot
        },
        ..old
    };
    let (global, local) = domains();
    let new_global = Domain {
        clock: Clock {
            domain: nz(30),
            ..global.clock
        },
        ..global
    };
    let new_local = Domain {
        clock: Clock {
            domain: nz(31),
            ..local.clock
        },
        ..local
    };
    let format = OffsetFormat {
        order: OffsetWordOrder::LowThenHigh,
        encoding: OffsetEncoding::TwosComplement,
        sense: OffsetSense::LocalMinusGlobal,
    };
    let mhz = NonZeroU16::new(160).ok_or("MAC clock frequency")?;
    let selector = Selector {
        chip: 0,
        pdev_mask: 1,
    };
    let old_binding = checked(Binding::new(
        old,
        selector,
        mhz,
        radio(),
        global,
        local,
        format,
    ))?;
    let new_binding = checked(Binding::new(
        new,
        selector,
        mhz,
        radio(),
        new_global,
        new_local,
        format,
    ))?;
    let received = ReceivedOffset::new(Origin::Radio(new), report);
    assert_eq!(
        old_binding.observe(received, correction()),
        Err(Error::Identity)
    );
    assert_eq!(
        new_binding.observe(
            ReceivedOffset::new(
                Origin::Radio(old),
                checked(MloOffset::parse(&BEACON_OFFSET))?
            ),
            correction()
        ),
        Err(Error::Identity)
    );
    let observation = checked(new_binding.observe(received, correction()))?;
    assert_eq!(observation.sample.source.anchor().ticks, 614_219_372);
    assert_eq!(observation.sample.target.anchor().ticks, 612_147_470);
    assert_eq!(observation.sample.source.anchor().clock, new_global.clock);
    assert_eq!(observation.sample.target.anchor().clock, new_local.clock);
    // Original IPQ PPDU 47 at byte 4912, QCN PPDU 2097239 at 30928.
    let displacement = observation
        .sample
        .target
        .anchor()
        .ticks
        .wrapping_sub(observation.sample.source.anchor().ticks);
    let ipq_start = beacon_ppdu_start(
        include_bytes!("fixtures/wbe-ppdu-beacon-ipq-negative.bin"),
        new,
    )?;
    let qcn_start = beacon_ppdu_start(
        include_bytes!("fixtures/wbe-ppdu-beacon-qcn-negative.bin"),
        qcn_ingress(new),
    )?;
    assert_eq!(ipq_start.ppdu(), 47);
    assert_eq!(qcn_start.ppdu(), 2_097_239);
    assert_eq!(ipq_start.raw(), 614_014_307);
    assert_eq!(qcn_start.raw(), 615_014_404);
    assert_eq!(ipq_start.raw().wrapping_add(displacement), ipq.timestamp);
    assert_eq!(ipq.timestamp, 611_942_405);
    assert_eq!(qcn.timestamp, qcn_start.raw());
    assert_ne!(qcn_start.raw().wrapping_add(displacement), qcn.timestamp);
    assert_eq!(report.offset_clocks_bits(), 59);
    Ok(())
}

// Two further original reports from the same cold-boot beacon receipt:
// timing payload offsets 15004 and 85060, independent synchronization events.
const REBOOT_OFFSET_SECOND: [u8; 32] = [
    0x28, 0x01, 0xa0, 0, 0xe4, 0x80, 0xab, 0x24, 0, 0, 0, 0, 0xa2, 0x62, 0xe0, 0xff, 0xff, 0xff,
    0xff, 0xff, 0x3b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
const REBOOT_OFFSET_LAST: [u8; 32] = [
    0x28, 0x01, 0xa0, 0, 0x0d, 0x94, 0x25, 0x25, 0, 0, 0, 0, 0xa2, 0x62, 0xe0, 0xff, 0xff, 0xff,
    0xff, 0xff, 0x3b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[test]
fn fractional_interpretations_enclose_exact_physical_tick_magnitudes() -> TestResult {
    use FractionalTreatment::{Add, EitherDirectionOrApplied, External, Subtract};
    for (bytes, lower, upper) in [(BEACON_OFFSET, 518, 519), (REBOOT_OFFSET, 368, 369)] {
        let report = checked(MloOffset::parse(&bytes))?;
        for (fractional, lo, hi) in [
            (Add, lower, upper),
            (Subtract, -upper, -lower),
            (EitherDirectionOrApplied, -upper, upper),
            (External, 0, 0),
        ] {
            let correction = Correction {
                fractional,
                residual_ns: checked(Interval::new(-250, 500))?,
            };
            assert_eq!(
                checked(correction.bounds(report))?,
                checked(Interval::new(lo - 250, hi + 500))?
            );
        }
    }
    Ok(())
}

#[test]
fn fractional_magnitude_rounds_outward_without_assuming_a_fixed_mac_frequency() -> TestResult {
    for frequency in [1_u16, 3, 160, 240, 320, u16::MAX] {
        for ticks in [0_u32, u32::from(frequency / 2), u32::from(frequency - 1)] {
            let mut bytes = REBOOT_OFFSET;
            bytes[2..4].copy_from_slice(&frequency.to_le_bytes());
            bytes[20..24].copy_from_slice(&ticks.to_le_bytes());
            let report = checked(MloOffset::parse(&bytes))?;
            let correction = Correction {
                fractional: FractionalTreatment::Add,
                residual_ns: Interval::ZERO,
            };
            let bounds = checked(correction.bounds(report))?;
            let numerator = i128::from(ticks) * 1000;
            assert!(bounds.lower() * i128::from(frequency) <= numerator);
            assert!(bounds.upper() * i128::from(frequency) >= numerator);
            assert!(bounds.width() <= 1);
            let negative = checked(
                Correction {
                    fractional: FractionalTreatment::Subtract,
                    ..correction
                }
                .bounds(report),
            )?;
            assert_eq!(negative.lower(), -bounds.upper());
            assert_eq!(negative.upper(), -bounds.lower());
        }
    }
    Ok(())
}

#[test]
fn invalid_fractional_magnitude_and_overflow_are_not_silently_truncated() -> TestResult {
    let correction = Correction {
        fractional: FractionalTreatment::Add,
        residual_ns: Interval::ZERO,
    };
    for (frequency, ticks) in [(0_u16, 0_u32), (160, 160), (160, u32::MAX)] {
        let mut bytes = REBOOT_OFFSET;
        bytes[2..4].copy_from_slice(&frequency.to_le_bytes());
        bytes[20..24].copy_from_slice(&ticks.to_le_bytes());
        let report = checked(MloOffset::parse(&bytes))?;
        assert_eq!(correction.bounds(report), Err(Error::Counter));
        assert_eq!(
            checked(
                Correction {
                    fractional: FractionalTreatment::External,
                    ..correction
                }
                .bounds(report)
            )?,
            Interval::ZERO
        );
    }
    let report = checked(MloOffset::parse(&REBOOT_OFFSET))?;
    let overflow = Correction {
        residual_ns: checked(Interval::new(i128::MAX - 1, i128::MAX))?,
        ..correction
    };
    assert_eq!(
        overflow.bounds(report),
        Err(Error::Correlation(
            wireless_mac80211::clock_correlation::Error::Overflow
        ))
    );
    Ok(())
}

fn cold_boot_binding() -> TestResult<Binding> {
    let (global, local) = domains();
    checked(Binding::new(
        ingress(),
        Selector {
            chip: 0,
            pdev_mask: 1,
        },
        NonZeroU16::new(160).ok_or("MHz")?,
        radio(),
        global,
        local,
        OffsetFormat {
            order: OffsetWordOrder::LowThenHigh,
            encoding: OffsetEncoding::TwosComplement,
            sense: OffsetSense::LocalMinusGlobal,
        },
    ))
}

fn received_offset(bytes: &[u8]) -> TestResult<ReceivedOffset> {
    Ok(ReceivedOffset::new(
        Origin::Radio(ingress()),
        checked(MloOffset::parse(bytes))?,
    ))
}

const fn fit_limits() -> Limits {
    // Test coverage assumptions, not physically measured oscillator bounds.
    Limits {
        drift_ppb: 10_000,
        wander_ppb: 0,
        outliers: 0,
        min_span_ns: 1_000_000_000,
        extrapolation_ns: 0,
    }
}

#[test]
fn repeated_sync_is_not_an_independent_estimator_constraint() -> TestResult {
    use wireless_mac80211::clock_correlation::Error as SharedError;
    let mut slots = [Slot::EMPTY; 4];
    let mut scratch = [Workspace::EMPTY; 6];
    let first = received_offset(&REBOOT_OFFSET)?;
    let second = received_offset(&REBOOT_OFFSET_SECOND)?;
    let correction = correction();
    let mut tracker = checked(OffsetTracker::new(
        cold_boot_binding()?,
        first,
        correction,
        fit_limits(),
        &mut slots,
    ))?;
    for _ in 0..10 {
        assert_eq!(checked(tracker.push(first, correction))?, None);
    }
    assert_eq!(tracker.len(), 1);
    assert_eq!(
        tracker.fit(&mut scratch),
        Err(Error::Correlation(SharedError::InsufficientEvidence))
    );
    let changed = Correction {
        residual_ns: Interval::ZERO,
        ..correction
    };
    assert_eq!(
        tracker.push(first, changed),
        Err(Error::Correlation(SharedError::Inconsistent))
    );
    assert_eq!(tracker.len(), 1);
    assert!(checked(tracker.push(second, correction))?.is_some());
    assert_eq!(
        tracker.push(first, correction),
        Err(Error::Correlation(SharedError::OutOfOrder))
    );
    assert_eq!(tracker.len(), 2);
    let stale = Ingress {
        boot: BootIdentity {
            generation: nz(3),
            ..ingress().boot
        },
        ..ingress()
    };
    assert_eq!(
        tracker.push(
            ReceivedOffset::new(
                Origin::Radio(stale),
                checked(MloOffset::parse(&REBOOT_OFFSET_LAST))?
            ),
            correction
        ),
        Err(Error::Identity)
    );
    assert_eq!(tracker.len(), 2);
    Ok(())
}

#[test]
fn fitted_cold_boot_mapping_covers_held_out_original_beacon() -> TestResult {
    use wireless_ieee80211::discovery::Observation as Beacon;
    // This is an independent held-out frame, not one of the input sync reports.
    // Original raw beacon prefix and PPDU 59, payload offset 15520.
    let prefix = [
        0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x70, 0x5a, 0x6f, 0x5a, 0xbb, 0x16,
        0x70, 0x5a, 0x6f, 0x5a, 0xbb, 0x16, 0xb0, 0x73, 0x05, 0x40, 0x8c, 0x24, 0, 0, 0, 0, 0x64,
        0, 0x31, 0x04,
    ];
    let beacon = checked(Beacon::parse(&prefix))?;
    assert_eq!(beacon.timestamp, 613_171_205);
    let mut slots = [Slot::EMPTY; 4];
    let mut scratch = [Workspace::EMPTY; 6];
    let correction = Correction {
        fractional: FractionalTreatment::EitherDirectionOrApplied,
        residual_ns: checked(Interval::new(-1000, 1000))?,
    };
    let mut tracker = checked(OffsetTracker::new(
        cold_boot_binding()?,
        received_offset(&REBOOT_OFFSET)?,
        correction,
        fit_limits(),
        &mut slots,
    ))?;
    for bytes in [REBOOT_OFFSET_SECOND, REBOOT_OFFSET_LAST] {
        assert!(checked(tracker.push(received_offset(&bytes)?, correction))?.is_some());
    }
    let mapping = checked(tracker.fit(&mut scratch))?;
    assert_eq!(mapping.sample_count(), 3);
    let (global, local) = domains();
    let evidence = beacon_ppdu_start(
        include_bytes!("fixtures/wbe-ppdu-beacon-ipq-heldout.bin"),
        ingress(),
    )?;
    assert_eq!(evidence.ppdu(), 59);
    assert_eq!(evidence.raw(), 615_243_107);
    let binding = checked(PacketBinding::new(
        ingress(),
        radio(),
        PacketField::PpduStart,
        global,
        nz(1),
    ))?;
    let reference = CounterReference {
        domain: global,
        counts: 0..=u64::MAX,
        ticks_per_count: nz(1),
        residual_ns: Interval::ZERO,
    };
    // Full raw64 count, independent semantic clock qualification and
    // test-only zero integer anchor residual. No inferred RF boundary.
    let packet = checked(binding.resolve_reference(evidence, Boundary::Unknown, &reference))?;
    let projected = checked(mapping.project_packet(packet.timestamp))?;
    assert!(
        checked(projected.relative_to(Stamp {
            clock: local.clock,
            ticks: beacon.timestamp
        }))?
        .contains(0)
    );
    // The packet cannot be translated outside the explicitly admitted horizon.
    assert_eq!(
        mapping.project(CrossTime::point(Stamp {
            clock: global.clock,
            ticks: 624_000_000
        })),
        Err(wireless_mac80211::clock_correlation::Error::OutsideValidity)
    );
    Ok(())
}

// Original #259 WBM status-only fixture, QCN ring 128, PPDU 0x20271e.
// The reference windows below are explicitly constructed test conditions,
// not measured absolute coarse counter phase.
#[test]
fn original_coarse_completion_resolves_only_one_admitted_wrap() -> TestResult {
    use wireless_mac80211::clock_correlation::Error as SharedError;
    let ring = foreign_ring()?;
    let entry = completion([
        0,
        0,
        0x40cc_0a00,
        0x8120_271e,
        0xb905_a33b,
        0x0f90_9267,
        0x8e8f_bf0f,
        0x1080_2000,
    ])?;
    let field = PacketField::TqmBufferTimestamp;
    let evidence = PacketEvidence::tqm(ring, entry, field).ok_or("original WBM record")?;
    let raw = 378_925;
    assert_eq!(evidence.raw(), raw);
    let period = 1_u64 << 19;
    let domain = Domain {
        clock: Clock {
            hz: nz(1_000_000),
            ..packet_domain().clock
        },
        ..packet_domain()
    };
    let count = raw + 2 * period;
    // The independently established asymmetric window spans almost a
    // period before the event; nearest-to-lower-bound would be wrong.
    let reference = CounterReference {
        domain,
        counts: count - period + 1..=count + 12,
        ticks_per_count: nz(1024),
        residual_ns: checked(Interval::new(-100, 200))?,
    };
    let observation = checked(CompletionObservation::from_reference(
        ring, evidence, field, &reference,
    ))?;
    assert_eq!(observation.coordinate(), coordinate(count, 1024));
    assert_eq!(observation.time().anchor().ticks, 1_461_761_024);
    assert_eq!(observation.time().ns(), reference.residual_ns);
    assert_eq!(observation.evidence(), evidence);
    assert_eq!(observation.domain(), domain);
    for counts in [count - period..=count, count..=count + period] {
        assert_eq!(
            CompletionObservation::from_reference(
                ring,
                evidence,
                field,
                &CounterReference {
                    counts,
                    ..reference
                }
            ),
            Err(Error::Correlation(SharedError::Ambiguous))
        );
    }
    assert_eq!(
        CompletionObservation::from_reference(
            ring,
            evidence,
            field,
            &CounterReference {
                counts: count + 1..=count + period - 1,
                ..reference
            }
        ),
        Err(Error::Correlation(SharedError::OutsideValidity))
    );
    let wrong = checked(CompletionRing::new(ring.boot(), 129))?;
    assert_eq!(
        CompletionObservation::from_reference(wrong, evidence, field, &reference),
        Err(Error::Identity)
    );
    assert_eq!(
        CompletionObservation::from_reference(ring, evidence, PacketField::TqmRateTsf, &reference),
        Err(Error::Packet)
    );
    assert_eq!(
        CompletionObservation::from_reference(
            ring,
            evidence,
            field,
            &CounterReference {
                domain: Domain {
                    class: Class::HostMonotonic(nz(10)),
                    ..domain
                },
                ..reference
            }
        ),
        Err(Error::Clock)
    );
    Ok(())
}

#[test]
fn bounded_counter_resolution_preserves_scale_and_full_width() -> TestResult {
    use wireless_mac80211::clock_correlation::Error as SharedError;
    let ring = foreign_ring()?;
    let entry = completion_fixture()?;
    let field = PacketField::TqmRateTsf;
    let evidence = PacketEvidence::tqm(ring, entry, field).ok_or("rate field")?;
    let expected = 0x1234_5678_89ab_cdef;
    assert_eq!(
        checked(evidence.resolve_coordinate(expected - 12..=expected + 1, nz(1)))?,
        coordinate(expected, 1)
    );
    assert_eq!(
        evidence.resolve_coordinate(expected..=expected, nz(u64::MAX)),
        Err(Error::Offset)
    );
    assert_eq!(
        evidence.resolve_coordinate(expected - (1 << 32)..=expected, nz(1)),
        Err(Error::Correlation(SharedError::Ambiguous))
    );

    let common = Common {
        start: Some(Start {
            phy_id: 1,
            channel: 1,
            frequency: 2412,
            timestamp: u64::MAX,
            rxframe_assert_timestamp: u32::MAX,
        }),
        ..Common::default()
    };
    let users: Box<[User; USERS]> = vec![User::default(); USERS]
        .into_boxed_slice()
        .try_into()
        .map_err(|_| "monitor users")?;
    let report = Report {
        ppdu: 1,
        common: &common,
        users: &users,
    };
    let rx = PacketEvidence::monitor(ingress(), report, PacketField::MonitorStart)
        .ok_or("monitor timing")?;
    assert_eq!(
        checked(rx.resolve_coordinate(0..=u64::MAX, nz(1)))?,
        coordinate(u64::MAX, 1)
    );
    assert_eq!(
        rx.resolve_coordinate(0..=u64::MAX - 1, nz(1)),
        Err(Error::Correlation(SharedError::OutsideValidity))
    );
    Ok(())
}

#[test]
fn completion_projection_requires_semantic_domain_and_mapping_horizon() -> TestResult {
    use wireless_mac80211::clock_correlation::Error as SharedError;
    let ring = foreign_ring()?;
    let entry = completion_fixture()?;
    let evidence =
        PacketEvidence::tqm(ring, entry, PacketField::TqmBufferTimestamp).ok_or("completion")?;
    let domain = Domain {
        clock: Clock {
            hz: nz(1_000_000),
            ..packet_domain().clock
        },
        ..packet_domain()
    };
    let reference = CounterReference {
        domain,
        counts: evidence.raw()..=evidence.raw(),
        ticks_per_count: nz(1024),
        residual_ns: checked(Interval::new(-30, 60))?,
    };
    let observation = checked(CompletionObservation::from_reference(
        ring,
        evidence,
        PacketField::TqmBufferTimestamp,
        &reference,
    ))?;
    let host = Domain {
        clock: Clock {
            domain: nz(99),
            hz: nz(1_000_000_000),
        },
        class: Class::HostMonotonic(nz(1)),
    };
    let anchor = observation.time().anchor().ticks;
    let target_ticks = 1_000_000_000;
    let fit = |source: Domain, start: u64| -> TestResult<_> {
        let source_stamp = Stamp {
            clock: source.clock,
            ticks: start,
        };
        let target = Stamp {
            clock: host.clock,
            ticks: target_ticks,
        };
        let mut estimator = checked(Estimator::new(
            checked(Pair::new(source, host))?,
            source_stamp,
            target,
            Limits {
                drift_ppb: 0,
                wander_ppb: 0,
                outliers: 0,
                min_span_ns: 1_000_000,
                extrapolation_ns: 0,
            },
            [Slot::EMPTY; 2],
        ))?;
        checked(estimator.push(Sample::point(source_stamp, target, 0, 0)))?;
        checked(estimator.push(Sample::point(
            Stamp {
                ticks: start + 2_000_000,
                ..source_stamp
            },
            Stamp {
                ticks: target_ticks + 2_000_000_000,
                ..target
            },
            0,
            0,
        )))?;
        checked(estimator.fit(&mut [Workspace::EMPTY; 2]))
    };
    let mapping = fit(domain, anchor - 1_000_000)?;
    let result = checked(observation.project(&mapping))?;
    assert_eq!(result.anchor().clock, host.clock);
    assert_eq!(
        checked(result.relative_to(Stamp {
            clock: host.clock,
            ticks: 2_000_000_000
        }))?,
        checked(Interval::new(-30, 60))?
    );
    let alien = Domain {
        class: Class::WlanGlobal(radio().device),
        ..domain
    };
    assert_eq!(
        observation.project(&fit(alien, anchor - 1_000_000)?),
        Err(Error::Clock)
    );
    assert_eq!(
        observation.project(&fit(domain, anchor + 100)?),
        Err(Error::Correlation(SharedError::OutsideValidity))
    );
    Ok(())
}

const SNAPSHOT_TSF_EXT: u64 = 0x90ab_cdef_1234_5678;
const SNAPSHOT_TIMER_EXT: u64 = 0x0123_4567_0123_4567;
const SNAPSHOT_PERIOD: u64 = 1 << 32;

fn snapshot_window_case() -> TestResult<(
    SnapshotBinding,
    ReceivedSnapshot,
    CounterReference,
    CounterReference,
)> {
    let route = SnapshotRoute {
        selectors: SnapshotSelectors::Automatic { mac_id: 2 },
        ..snapshot_route()?
    };
    let domain = packet_domain();
    let binding = checked(SnapshotBinding::new(
        route,
        radio(),
        domains().1,
        domain,
        nz(8),
    ))?;
    let mut bytes = SNAPSHOT;
    bytes[40] = 1;
    bytes[16..20].fill(0);
    bytes[24..28].fill(0);
    let received = received_snapshot(route, &bytes)?;
    let period = SNAPSHOT_PERIOD;
    let tsf_count = SNAPSHOT_TSF_EXT;
    let timer_count = SNAPSHOT_TIMER_EXT;
    let tsf = CounterReference {
        domain: domains().1,
        counts: tsf_count - period + 1..=tsf_count + 3,
        ticks_per_count: nz(1),
        residual_ns: checked(Interval::new(-90, 110))?,
    };
    let timer = CounterReference {
        domain,
        counts: timer_count - 3..=timer_count + period - 1,
        ticks_per_count: nz(8),
        residual_ns: checked(Interval::new(40, 190))?,
    };
    Ok((binding, received, tsf, timer))
}

#[test]
fn snapshot_windows_resolve_both_independent_wrap_histories() -> TestResult {
    let (binding, received, tsf, timer) = snapshot_window_case()?;
    let tsf_count = SNAPSHOT_TSF_EXT;
    let timer_count = SNAPSHOT_TIMER_EXT;
    let observation = checked(binding.resolve_references(received, &tsf, &timer))?;
    assert_eq!(observation.measurement.tsf, coordinate(tsf_count, 1));
    assert_eq!(observation.measurement.qtimer, coordinate(timer_count, 8));
    assert_eq!(
        observation.measurement.sample.source.anchor().ticks,
        tsf_count
    );
    assert_eq!(
        observation.measurement.sample.target.anchor().ticks,
        0x091a_2b38_091a_2b38
    );
    assert_eq!(observation.measurement.sample.source.ns(), tsf.residual_ns);
    assert_eq!(
        observation.measurement.sample.target.ns(),
        timer.residual_ns
    );
    Ok(())
}

#[test]
fn snapshot_windows_reject_ambiguous_foreign_and_unavailable_counts() -> TestResult {
    use wireless_mac80211::clock_correlation::Error as SharedError;
    let (binding, received, tsf, timer) = snapshot_window_case()?;
    let tsf_count = SNAPSHOT_TSF_EXT;
    let timer_count = SNAPSHOT_TIMER_EXT;
    let period = SNAPSHOT_PERIOD;
    let domain = timer.domain;
    for (tsf_window, timer_window, reason) in [
        (
            tsf_count - period..=tsf_count,
            timer.counts.clone(),
            SharedError::Ambiguous,
        ),
        (
            tsf.counts.clone(),
            timer_count..=timer_count + period,
            SharedError::Ambiguous,
        ),
        (
            tsf.counts.clone(),
            timer_count + 1..=timer_count + period - 1,
            SharedError::OutsideValidity,
        ),
    ] {
        assert_eq!(
            binding.resolve_references(
                received,
                &CounterReference {
                    counts: tsf_window,
                    ..tsf
                },
                &CounterReference {
                    counts: timer_window,
                    ..timer
                }
            ),
            Err(Error::Correlation(reason))
        );
    }
    let wrong = CounterReference {
        ticks_per_count: nz(1),
        ..timer.clone()
    };
    assert_eq!(
        binding.resolve_references(received, &tsf, &wrong),
        Err(Error::Counter)
    );
    let wrong = CounterReference {
        domain: Domain {
            class: Class::WlanGlobal(radio().device),
            ..domain
        },
        ..timer.clone()
    };
    assert_eq!(
        binding.resolve_references(received, &tsf, &wrong),
        Err(Error::Clock)
    );
    let stale = ReceivedSnapshot::new(
        Origin::Boot(ingress().boot),
        received.endpoint(),
        received.snapshot(),
    );
    assert_eq!(
        binding.resolve_references(stale, &tsf, &timer),
        Err(Error::Identity)
    );
    Ok(())
}

#[test]
fn explicit_snapshot_window_never_substitutes_a_matching_low_word() -> TestResult {
    use wireless_mac80211::clock_correlation::Error as SharedError;
    let route = snapshot_route()?;
    let binding = snapshot_binding(route)?;
    let received = received_snapshot(route, &SNAPSHOT)?;
    let measurement = explicit_measurement();
    let tsf = CounterReference {
        domain: domains().1,
        counts: 0..=u64::MAX,
        ticks_per_count: nz(1),
        residual_ns: measurement.sample.source.ns(),
    };
    let timer = CounterReference {
        domain: packet_domain(),
        counts: 0..=u64::MAX,
        ticks_per_count: nz(1),
        residual_ns: measurement.sample.target.ns(),
    };
    assert_eq!(
        checked(binding.resolve_references(received, &tsf, &timer))?.measurement,
        measurement
    );
    let shifted = measurement.qtimer.count ^ (1 << 32);
    let wrong = CounterReference {
        counts: shifted..=shifted,
        ..timer
    };
    assert_eq!(
        binding.resolve_references(received, &tsf, &wrong),
        Err(Error::Correlation(SharedError::OutsideValidity))
    );
    Ok(())
}

#[test]
fn raw_rxframe_assert_timer_has_its_own_width_scale_and_provenance() -> TestResult {
    use wireless_mac80211::clock_correlation::Error as SharedError;
    let common = Common {
        start: Some(Start {
            phy_id: 0x1234,
            channel: 1,
            frequency: 2412,
            timestamp: 0x0123_4567_89ab_cdef,
            rxframe_assert_timestamp: 0x7654_3210,
        }),
        timing: Some(Timing {
            wb_timestamp: 0x8765_4321_0123_4567,
            duration: 123,
        }),
        ..Common::default()
    };
    let users: Box<[User; USERS]> = vec![User::default(); USERS]
        .into_boxed_slice()
        .try_into()
        .map_err(|_| "monitor users")?;
    let report = Report {
        ppdu: 0xfeed_1234,
        common: &common,
        users: &users,
    };
    let field = PacketField::MonitorRxFrameAssert;
    let evidence = PacketEvidence::monitor(ingress(), report, field).ok_or("MAC timer")?;
    assert_eq!(evidence.ppdu(), 0xfeed_1234);
    assert_eq!(evidence.field().bits(), 32);
    assert_eq!(evidence.raw(), 0x7654_3210);
    assert_eq!(evidence.field().direction(), Direction::Rx);
    let domain = packet_domain();
    let binding = checked(PacketBinding::new(ingress(), radio(), field, domain, nz(4)))?;
    let count = 0x0012_3456_7654_3210;
    let reference = CounterReference {
        domain,
        counts: count - 10..=count + 1,
        ticks_per_count: nz(4),
        residual_ns: checked(Interval::new(-2, 3))?,
    };
    let observation = checked(binding.resolve_reference(evidence, Boundary::Unknown, &reference))?;
    assert_eq!(observation.coordinate, coordinate(count, 4));
    assert_eq!(
        observation.timestamp.time().anchor().ticks,
        0x0048_d159_d950_c840
    );
    assert_eq!(observation.timestamp.time().ns(), reference.residual_ns);
    let ambiguous = CounterReference {
        counts: count - (1 << 32)..=count,
        ..reference
    };
    assert_eq!(
        binding.resolve_reference(evidence, Boundary::Unknown, &ambiguous),
        Err(Error::Correlation(SharedError::Ambiguous))
    );
    assert_eq!(
        PacketBinding::new(
            ingress(),
            radio(),
            PacketField::MonitorWbTimestamp,
            domains().1,
            nz(1)
        ),
        Err(Error::Clock)
    );
    assert_eq!(
        PacketBinding::new(
            ingress(),
            radio(),
            PacketField::MonitorWbTimestamp,
            domain,
            nz(1)
        ),
        Err(Error::Clock)
    );
    // 320 shared 320 MHz ticks per original microsecond count.
    checked(PacketBinding::new(
        ingress(),
        radio(),
        PacketField::MonitorWbTimestamp,
        domain,
        nz(320),
    ))?;
    Ok(())
}

// Third stock boot, original first/last timing payloads at 6136 and
// 83656 in stock-1915/first/reports.bin, SHA256 5cb682f7...
// Global counter high word is already one; no synthetic extension.
#[test]
fn original_sync_reports_above_low_word_wrap_keep_full_coordinates() -> TestResult {
    let first = [
        0x28, 1, 0xa0, 0, 0xe4, 0xd4, 0x7c, 0x08, 1, 0, 0, 0, 0xb8, 0x55, 0xe0, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x69, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let last = [
        0x28, 1, 0xa0, 0, 0x99, 0x2a, 0x06, 0x09, 1, 0, 0, 0, 0xb8, 0x55, 0xe0, 0xff, 0xff, 0xff,
        0xff, 0xff, 0x69, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let binding = cold_boot_binding()?;
    let correction = Correction {
        fractional: FractionalTreatment::EitherDirectionOrApplied,
        residual_ns: Interval::ZERO,
    };
    for (bytes, global, local) in [
        (first, 4_437_365_988, 4_435_290_780),
        (last, 4_446_366_361, 4_444_291_153),
    ] {
        let report = checked(MloOffset::parse(&bytes))?;
        assert_eq!(report.sync_global_us(), global);
        assert_eq!(report.offset_words(), [0xffe0_55b8, u32::MAX]);
        assert_eq!(report.offset_clocks_bits(), 105);
        let observation = checked(binding.observe(
            ReceivedOffset::new(Origin::Radio(ingress()), report),
            correction,
        ))?;
        assert_eq!(observation.sample.source.anchor().ticks, global);
        assert_eq!(observation.sample.target.anchor().ticks, local);
        // 105/160 MHz = 656.25 ns: bound only the possible fractional
        // interpretation, not the physical accuracy of this sync event.
        assert_eq!(
            observation.sample.target.ns(),
            checked(Interval::new(-657, 657))?
        );
    }
    Ok(())
}

fn assert_ppdu_clock_binding(
    evidence: PacketEvidence,
    physical: Ingress,
    shared: Radio,
    domain: Domain,
) -> TestResult {
    let start = evidence.raw();
    let binding = checked(PacketBinding::new(
        physical,
        shared,
        PacketField::PpduStart,
        domain,
        nz(1),
    ))?;
    let reference = CounterReference {
        domain,
        counts: start..=start,
        ticks_per_count: nz(1),
        residual_ns: checked(Interval::new(-1000, 1000))?,
    };
    let observation = checked(binding.resolve_reference(evidence, Boundary::Unknown, &reference))?;
    assert_eq!(observation.timestamp.domain(), domain);
    assert_eq!(observation.timestamp.boundary(), Boundary::Unknown);
    assert_eq!(observation.timestamp.time().anchor().ticks, start);
    assert_eq!(observation.timestamp.time().ns(), reference.residual_ns);
    let stale = Ingress {
        boot: BootIdentity {
            generation: nz(99),
            ..physical.boot
        },
        ..physical
    };
    let stale_binding = checked(PacketBinding::new(
        stale,
        shared,
        PacketField::PpduStart,
        domain,
        nz(1),
    ))?;
    assert_eq!(
        stale_binding.resolve_reference(evidence, Boundary::Unknown, &reference),
        Err(Error::Identity)
    );
    assert_eq!(
        PacketBinding::new(physical, shared, PacketField::PpduStart, domain, nz(2)),
        Err(Error::Clock)
    );
    Ok(())
}

#[test]
fn original_ppdu_start_evidence_keeps_member_and_counter_domain_independent() -> TestResult {
    use wireless_ath12k::ppdu_telemetry::{
        Profile, Report as PpduReport,
        local::{LocalReport, Route},
    };
    let qcn_ingress = Ingress {
        boot: BootIdentity {
            device: nz(3),
            generation: nz(4),
        },
        firmware_pdev: 17,
    };
    let qcn_radio = Radio {
        device: nz(12),
        radio: nz(13),
    };
    let qcn_tsf = Domain {
        clock: Clock {
            domain: nz(22),
            hz: nz(1_000_000),
        },
        class: Class::Tsf {
            radio: qcn_radio,
            link: None,
        },
    };
    // Two original WBE reports from the mixed observer. Clock-domain
    // selections are explicit here; prior independent beacon witnesses
    // establish the producer interpretation, not the radio selector alone.
    for (bytes, physical, shared, domain, id, start, header) in [
        (
            include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-data.bin").as_slice(),
            ingress(),
            radio(),
            domains().0,
            10_128,
            1_383_238_498_u64,
            3_999_142_536,
        ),
        (
            include_bytes!("fixtures/wbe-ppdu-qcn6432-eht160.bin").as_slice(),
            qcn_ingress,
            qcn_radio,
            qcn_tsf,
            2_107_231,
            1_472_872_111_188_u64,
            3_993_296_571,
        ),
    ] {
        let route = Route {
            radio: physical,
            wire_pdev: 1,
            mac: 0,
            local_pdev: 0,
            hardware_link: 0,
        };
        let report = checked(PpduReport::parse(Profile::Wave7Wbe, bytes))?;
        let local = checked(LocalReport::new(route, report))?.ok_or("common")?;
        assert_eq!(local.header().timestamp_us, header);
        let evidence = PacketEvidence::ppdu_start(local).ok_or("full start")?;
        assert_eq!(evidence.source(), PacketSource::Radio(physical));
        assert_eq!(evidence.field(), PacketField::PpduStart);
        assert_eq!(evidence.ppdu(), id);
        assert_eq!(evidence.raw(), start);
        assert_eq!(evidence.field().bits(), 64);
        assert_eq!(evidence.field().direction(), Direction::Tx);
        assert_ppdu_clock_binding(evidence, physical, shared, domain)?;
    }
    let report = checked(PpduReport::parse(
        Profile::Wave7Wbe,
        include_bytes!("fixtures/wbe-ppdu-ipq5332-mlo-ack.bin"),
    ))?;
    let route = Route {
        radio: ingress(),
        wire_pdev: 1,
        mac: 0,
        local_pdev: 0,
        hardware_link: 0,
    };
    assert_eq!(checked(LocalReport::new(route, report))?, None);
    Ok(())
}
