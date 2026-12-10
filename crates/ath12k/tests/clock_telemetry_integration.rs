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
fn reading(member: u64, raw: u32, before: u64, after: u64) -> TqmReferenceRead {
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
                ..r.clone()
            }
        ),
        Err(Error::Correlation(SharedError::Ambiguous))
    );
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
    assert!(io.reads.is_empty());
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
