// SPDX-License-Identifier: GPL-2.0-only
//! Qualified clock correlation and uncertainty coverage regressions.

use core::num::NonZeroU64;
use wireless_mac80211::{
    clock_correlation::*,
    telemetry::{Clock, Stamp},
};

fn nz(value: u64) -> NonZeroU64 {
    NonZeroU64::new(value).unwrap_or(NonZeroU64::MIN)
}

fn domain(id: u64, hz: u64, class: Class) -> Domain {
    Domain {
        clock: Clock {
            domain: nz(id),
            hz: nz(hz),
        },
        class,
    }
}

fn radio(id: u64) -> Radio {
    Radio {
        device: nz(1),
        radio: nz(id),
    }
}

fn tsf(id: u64, hz: u64) -> Domain {
    domain(
        id,
        hz,
        Class::Tsf {
            radio: radio(id),
            link: None,
        },
    )
}

const fn at(domain: Domain, ticks: u64) -> Stamp {
    Stamp {
        clock: domain.clock,
        ticks,
    }
}

const fn shifted(anchor: Stamp, delta: i64) -> Stamp {
    Stamp {
        ticks: anchor.ticks.wrapping_add_signed(delta),
        ..anchor
    }
}

const fn limits(outliers: usize) -> Limits {
    Limits {
        drift_ppb: 150_000,
        wander_ppb: 2_000,
        outliers,
        min_span_ns: 1_000_000,
        extrapolation_ns: 20_000_000,
    }
}

fn fit<const N: usize>(est: &Estimator<[Slot; N]>) -> Result<Mapping> {
    let count = Estimator::<[Slot; N]>::required_workspace(N)?;
    est.fit(&mut vec![Workspace::EMPTY; count])
}

#[test]
fn signed_rational_conversion_and_compensation() -> Result<()> {
    let d = tsf(1, 3);
    let anchor = at(d, 1);
    let neg = CrossTime::point(at(d, 0)).relative_to(anchor)?;
    assert_eq!(neg, Interval::new(-333_333_334, -333_333_333)?);
    let pos = CrossTime::point(at(d, 2)).relative_to(anchor)?;
    assert_eq!(pos, Interval::new(333_333_333, 333_333_334)?);
    assert_eq!(
        CrossTime::around(anchor, -12, 3).ns(),
        Interval::new(-15, -9)?
    );
    assert_eq!(
        CrossTime::new(anchor, neg).tick_bounds()?,
        [at(d, u64::MAX), anchor]
    );
    assert_eq!(
        CrossTime::point(at(d, 1_u64.wrapping_add(1 << 63))).relative_to(anchor),
        Err(Error::Ambiguous)
    );
    let fast = tsf(2, u64::MAX);
    assert_eq!(
        CrossTime::new(at(fast, 0), Interval::new(i128::MAX, i128::MAX)?).tick_bounds(),
        Err(Error::Overflow)
    );
    Ok(())
}

#[test]
fn counter_rollover_reordering_and_explicit_reset() -> Result<()> {
    let d = tsf(1, 1_000_000);
    let start = u64::from(u32::MAX) - 2;
    let mut counter = Counter::new(at(d, start), 32)?;
    assert_eq!(counter.observe(4)?, at(d, start + 7));
    assert_eq!(counter.near(u64::from(u32::MAX))?, at(d, start + 2));
    assert_eq!(counter.stamp(), at(d, start + 7));
    assert_eq!(counter.observe(3), Err(Error::Ambiguous));
    assert_eq!(counter.observe((1 << 31) + 4), Err(Error::Ambiguous));
    assert_eq!(counter.near((1 << 31) + 4), Err(Error::Ambiguous));
    assert_eq!(counter.observe(1 << 32), Err(Error::Invalid));
    assert_eq!(counter.restart(d.clock, 0), Err(Error::Clock));
    let reset = tsf(3, 1_000_000);
    assert_eq!(counter.restart(reset.clock, 17)?, at(reset, 17));
    let mut full = Counter::new(at(d, u64::MAX - 2), 64)?;
    assert_eq!(full.observe(3)?, at(d, 3));
    assert_eq!(full.near(u64::MAX)?, at(d, u64::MAX));
    assert!(matches!(Counter::new(at(d, 0), 0), Err(Error::Invalid)));
    assert!(matches!(Counter::new(at(d, 0), 65), Err(Error::Invalid)));
    Ok(())
}

#[test]
fn bounded_counter_extension_matches_all_small_window_candidates() {
    // Independent exhaustive oracle: enumerate possible physical counts,
    // including windows spanning zero, one or several raw periods.
    for bits in 1..=5 {
        let period = 1_u64 << bits;
        for first in 0..=2 * period {
            for last in first..=3 * period {
                for raw in 0..period {
                    let mut matches = (first..=last).filter(|count| count % period == raw);
                    let expected = match (matches.next(), matches.next()) {
                        (None, _) => Err(Error::OutsideValidity),
                        (Some(count), None) => Ok(count),
                        (Some(_), Some(_)) => Err(Error::Ambiguous),
                    };
                    assert_eq!(
                        Counter::resolve(raw, bits, first..=last),
                        expected,
                        "bits={bits} raw={raw} window={first}..={last}"
                    );
                }
            }
        }
    }
}

#[test]
fn bounded_counter_extension_handles_full_width_and_unrepresentable_wrap() {
    assert_eq!(Counter::resolve(0, 64, 0..=u64::MAX), Ok(0));
    assert_eq!(Counter::resolve(u64::MAX, 64, 0..=u64::MAX), Ok(u64::MAX));
    assert_eq!(
        Counter::resolve(0, 64, 1..=u64::MAX),
        Err(Error::OutsideValidity)
    );
    assert_eq!(
        Counter::resolve(u64::MAX - 1, 64, u64::MAX..=u64::MAX),
        Err(Error::OutsideValidity)
    );
    assert_eq!(Counter::resolve(0, 63, 0..=u64::MAX), Err(Error::Ambiguous));
    assert_eq!(
        Counter::resolve((1 << 63) - 1, 63, (1 << 63)..=u64::MAX),
        Ok(u64::MAX)
    );
    assert_eq!(
        Counter::resolve(0, 19, (u64::MAX - 2)..=u64::MAX),
        Err(Error::OutsideValidity)
    );
    assert_eq!(
        Counter::resolve((1 << 19) - 1, 19, (u64::MAX - 2)..=u64::MAX),
        Ok(u64::MAX)
    );
    assert_eq!(Counter::resolve(0, 0, 0..=0), Err(Error::Invalid));
    assert_eq!(Counter::resolve(0, 65, 0..=0), Err(Error::Invalid));
    assert_eq!(Counter::resolve(4, 2, 0..=8), Err(Error::Invalid));
    assert_eq!(
        Counter::resolve(0, 2, core::ops::RangeInclusive::new(4, 3)),
        Err(Error::Invalid)
    );
    let mut consumed = 7..=7;
    assert_eq!(consumed.next(), Some(7));
    assert_eq!(Counter::resolve(3, 2, consumed), Err(Error::Invalid));
}

#[test]
fn robust_drift_wander_and_outlier_coverage_across_wrap() -> Result<()> {
    let source_domain = tsf(1, 1_000_000_000);
    let target_domain = domain(2, 1_000_000_000, Class::WlanGlobal(nz(1)));
    let source_anchor = at(source_domain, u64::MAX - 42_000_000);
    let target_anchor = at(target_domain, 31_000_000);
    for drift in [-120_000_i64, -1, 0, 1, 120_000] {
        for offset in [-1_234_567_i64, 0, 7_654_321] {
            let mut est = Estimator::new(
                Pair::new(source_domain, target_domain)?,
                source_anchor,
                target_anchor,
                limits(2),
                [Slot::EMPTY; 16],
            )?;
            for i in -8_i64..8 {
                let x = i * 10_000_000;
                let noise = x.abs() / 1_000_000 * if i % 2 == 0 { 1 } else { -1 };
                let y = x + x * drift / 1_000_000_000 + offset + noise;
                let gross = if i == -3 {
                    900_000_000
                } else if i == 4 {
                    -900_000_000
                } else {
                    0
                };
                est.push(Sample::point(
                    shifted(source_anchor, x),
                    shifted(target_anchor, y + gross + 29),
                    -29,
                    100,
                ))?;
            }
            let map = fit(&est)?;
            assert_eq!(map.sample_count(), 16);
            assert_eq!(map.outlier_budget(), 2);
            assert!(map.drift_ppb().contains(i128::from(drift)));
            assert!(map.offset_ns().contains(i128::from(offset)));
            // A prior-only estimate (300,000 ppb wide) would cover the
            // truth but provide little information. With a 150 ms span,
            // 14 inliers, sub-microsecond uncertainty and 2 ppm wander,
            // require useful conservative envelopes, not exact endpoints.
            assert!(map.drift_ppb().width() <= 30_000);
            assert!(map.offset_ns().width() <= 2_000);
            for i in -5_i64..5 {
                let x = i * 10_000_000;
                let y = x + x * drift / 1_000_000_000 + offset;
                let projected = map.project(CrossTime::point(shifted(source_anchor, x)))?;
                let expected = i128::from(y);
                let wander = i128::from(x.abs() / 500_000);
                assert!(projected.ns().contains(expected - wander));
                assert!(projected.ns().contains(expected + wander));
                assert!(projected.ns().width() <= 4_000);
                let inverse = map.project_back(CrossTime::point(shifted(target_anchor, y)))?;
                assert!(inverse.ns().contains(i128::from(x)));
                assert!(inverse.ns().width() <= 4_000);
            }
        }
    }
    Ok(())
}

#[test]
fn cross_radio_and_host_mapping_preserves_uncertainty() -> Result<()> {
    let a = tsf(1, 1_000_000);
    let b = tsf(2, 3_000_000);
    let g = domain(3, 19_200_000, Class::WlanGlobal(nz(1)));
    let host = domain(
        4,
        1_000_000_000,
        Class::HostPhc {
            host: nz(5),
            phc: nz(6),
        },
    );
    let aa = at(a, 100_000);
    let bb = at(b, 200_000);
    let gg = at(g, 500_000);
    let hh = at(host, 900_000);
    let cfg = Limits {
        drift_ppb: 0,
        wander_ppb: 0,
        ..limits(0)
    };
    let mut ag = Estimator::new(Pair::new(a, g)?, aa, gg, cfg, [Slot::EMPTY; 8])?;
    let mut bg = Estimator::new(Pair::new(b, g)?, bb, gg, cfg, [Slot::EMPTY; 8])?;
    let mut gh = Estimator::new(Pair::new(g, host)?, gg, hh, cfg, [Slot::EMPTY; 8])?;
    for i in 0..8 {
        let ga = shifted(gg, i * 192_000 + 192);
        ag.push(Sample::point(shifted(aa, i * 10_000), ga, 0, 100))?;
        bg.push(Sample::point(
            shifted(bb, i * 30_000),
            shifted(ga, -384),
            0,
            100,
        ))?;
        gh.push(Sample::bracket(
            shifted(gg, i * 192_000),
            shifted(hh, i * 10_000_000 - 20),
            shifted(hh, i * 10_000_000 + 20),
            10,
            5,
        )?)?;
    }
    let ag = fit(&ag)?;
    let bg = fit(&bg)?;
    let gh = fit(&gh)?;
    let packet = PacketTimestamp::new(
        radio(1),
        Direction::Rx,
        Boundary::PhyStart,
        a,
        CrossTime::around(shifted(aa, 30_000), 0, 50),
    )?;
    let global = ag.project_packet(packet)?;
    let other = bg.project_back(global)?;
    assert!(other.ns().contains(30_020_000));
    let phc = gh.project(global)?;
    assert!(phc.ns().contains(30_010_010));
    assert_eq!(phc.anchor().clock, host.clock);
    assert!((100..=2_000).contains(&phc.ns().width()));
    assert!(other.ns().width() <= 2_000);
    assert_eq!(bg.project(packet.time()), Err(Error::Clock));
    assert_eq!(
        PacketTimestamp::new(radio(2), Direction::Tx, Boundary::MacEnd, a, packet.time()),
        Err(Error::Clock)
    );
    assert_eq!(
        PacketTimestamp::new(radio(1), Direction::Rx, Boundary::Unknown, host, phc),
        Err(Error::Clock)
    );
    assert!(Pair::new(a, a).is_err());
    Ok(())
}

#[test]
fn ring_validity_evidence_and_rejection_are_explicit() -> Result<()> {
    let a = tsf(1, 1_000_000_000);
    let b = tsf(2, 1_000_000_000);
    let s = at(a, 0);
    let t = at(b, 0);
    let cfg = Limits {
        drift_ppb: 0,
        wander_ppb: 0,
        extrapolation_ns: 0,
        ..limits(0)
    };
    let mut est = Estimator::new(Pair::new(a, b)?, s, t, cfg, [Slot::EMPTY; 4])?;
    assert_eq!(fit(&est), Err(Error::InsufficientEvidence));
    for i in 0..10 {
        est.push(Sample::point(
            shifted(s, i * 2_000_000),
            shifted(t, i * 2_000_000 - 123),
            0,
            0,
        ))?;
    }
    assert_eq!(est.len(), 4);
    assert_eq!(est.fit(&mut []), Err(Error::Capacity));
    let map = fit(&est)?;
    assert_eq!(map.offset_ns(), Interval::new(-123, -123)?);
    assert_eq!(map.validity_ns(), Interval::new(12_000_000, 18_000_000)?);
    assert_eq!(
        map.project(CrossTime::point(shifted(s, 11_999_999))),
        Err(Error::OutsideValidity)
    );
    assert_eq!(
        map.project(CrossTime::around(shifted(s, 18_000_000), 0, 1)),
        Err(Error::OutsideValidity)
    );
    assert_eq!(
        map.project_back(CrossTime::point(shifted(t, 11_999_000))),
        Err(Error::OutsideValidity)
    );
    let wrong = at(tsf(5, 1_000_000_000), 18_000_000);
    assert_eq!(est.push(Sample::point(wrong, t, 0, 0)), Err(Error::Clock));
    assert_eq!(est.push(Sample::point(s, t, 0, 0)), Err(Error::OutOfOrder));
    let after_rejection = fit(&est)?;
    assert_eq!(after_rejection.sample_count(), 4);
    assert_eq!(after_rejection.validity_ns(), map.validity_ns());
    assert_eq!(
        after_rejection
            .project(CrossTime::point(shifted(s, 15_000_000)))?
            .ns(),
        Interval::new(14_999_877, 14_999_877)?
    );
    assert_eq!(map.project(CrossTime::point(wrong)), Err(Error::Clock));
    let mut fresh = Estimator::new(Pair::new(a, b)?, s, t, cfg, est.into_storage())?;
    fresh.push(Sample::point(s, t, 0, 0))?;
    fresh.push(Sample::point(
        shifted(s, 10_000_000),
        shifted(t, 20_000_000),
        0,
        0,
    ))?;
    assert_eq!(fit(&fresh), Err(Error::Inconsistent));
    assert_eq!(
        Sample::bracket(s, shifted(t, 1), t, 0, 0),
        Err(Error::OutOfOrder)
    );
    assert!(matches!(
        Estimator::new(Pair::new(a, b)?, s, t, limits(2), [Slot::EMPTY; 5]),
        Err(Error::Capacity)
    ));
    Ok(())
}

#[test]
fn interval_samples_cover_every_two_outlier_placement() -> Result<()> {
    let source = tsf(1, 1_000_000_000);
    let target = tsf(2, 1_000_000_000);
    let src = at(source, 0);
    let dst = at(target, u64::MAX - 1_000_000);
    let cfg = Limits {
        wander_ppb: 0,
        ..limits(2)
    };
    // Vary the actual measurement instant within both reported intervals,
    // including the two endpoints. Gross errors have arbitrary signs.
    for bad_a in 0..8 {
        for bad_b in bad_a + 1..8 {
            let mut est =
                Estimator::new(Pair::new(source, target)?, src, dst, cfg, [Slot::EMPTY; 8])?;
            for i in 0_i64..8 {
                let x = i * 10_000_000;
                let drift = -70_000;
                let y = x + x * drift / 1_000_000_000 - 2700;
                let error = if i == bad_a {
                    800_000_000
                } else if i == bad_b {
                    -600_000_000
                } else {
                    0
                };
                est.push(Sample {
                    source: CrossTime::around(
                        shifted(src, x + if i % 2 == 0 { 13 } else { -13 }),
                        0,
                        13,
                    ),
                    target: CrossTime::around(
                        shifted(dst, y + error + if i % 2 == 0 { -41 } else { 41 }),
                        0,
                        41,
                    ),
                })?;
            }
            let map = fit(&est)?;
            assert!(map.drift_ppb().contains(-70_000));
            assert!(map.offset_ns().contains(-2700));
            // Even the closest inlier pair spans 10 ms and each measured
            // instant is uncertain by at most 108 ns end-to-end.
            assert!(map.drift_ppb().width() <= 30_000);
            assert!(map.offset_ns().width() <= 3_000);
            let x = 35_000_000;
            let y = x - x * 70_000 / 1_000_000_000 - 2700;
            assert!(
                map.project(CrossTime::around(shifted(src, x), 0, 10))?
                    .ns()
                    .contains(i128::from(y))
            );
            assert!(
                map.project_back(CrossTime::point(shifted(dst, y)))?
                    .ns()
                    .contains(i128::from(x))
            );
        }
    }
    Ok(())
}

#[test]
fn device_counter_is_neither_a_radio_clock_nor_a_firmware_global_clock() -> Result<()> {
    let source = domain(
        80,
        1_000_000,
        Class::DeviceCounter {
            device: nz(1),
            counter: nz(81),
        },
    );
    let time = CrossTime::point(at(source, 123));
    for owner in [radio(1), radio(2)] {
        let packet = PacketTimestamp::new(owner, Direction::Rx, Boundary::Unknown, source, time)?;
        assert_eq!(packet.radio(), owner);
        assert_eq!(packet.domain(), source);
    }
    assert_eq!(
        PacketTimestamp::new(
            Radio {
                device: nz(2),
                radio: nz(1)
            },
            Direction::Rx,
            Boundary::Unknown,
            source,
            time
        ),
        Err(Error::Clock)
    );
    let same_ticks_different_kind = Domain {
        class: Class::WlanGlobal(nz(1)),
        ..source
    };
    assert_eq!(
        Pair::new(source, same_ticks_different_kind),
        Err(Error::Clock)
    );
    Ok(())
}

#[test]
fn forward_window_bounds_integer_counts_with_signed_endpoint_residuals() -> Result<()> {
    let source = tsf(1, 1_000_000);
    let anchor = at(source, 100);
    assert_eq!(
        Counter::forward_window(
            anchor,
            Interval::new(9000, 11000)?,
            0,
            Interval::new(-200, 300)?,
            Interval::new(-400, 500)?
        )?,
        109..=111
    );
    // The true elapsed source time may be a fractional tick. Integer
    // anchors cannot be admitted merely because outward rounding covers them.
    assert_eq!(
        Counter::forward_window(
            anchor,
            Interval::new(1, 999)?,
            0,
            Interval::ZERO,
            Interval::ZERO
        ),
        Err(Error::OutsideValidity)
    );
    assert_eq!(
        Counter::forward_window(
            anchor,
            Interval::ZERO,
            0,
            Interval::new(-2000, -1000)?,
            Interval::ZERO
        ),
        Err(Error::OutsideValidity)
    );
    assert_eq!(
        Counter::forward_window(
            anchor,
            Interval::new(0, 1000)?,
            0,
            Interval::new(-2000, 0)?,
            Interval::ZERO
        )?,
        100..=101
    );
    let span = 2 * (1_u64 << 32) + 77;
    assert_eq!(
        Counter::forward_window(
            anchor,
            Interval::new(i128::from(span) * 1000, i128::from(span) * 1000)?,
            0,
            Interval::ZERO,
            Interval::ZERO
        )?,
        100 + span..=100 + span
    );
    assert_eq!(
        Counter::forward_window(
            at(source, u64::MAX),
            Interval::new(1000, 1000)?,
            0,
            Interval::ZERO,
            Interval::ZERO
        ),
        Err(Error::Overflow)
    );
    Ok(())
}

#[test]
fn occurrence_window_matches_enumeration_at_multiple_rates_and_scales() -> Result<()> {
    for hz in [1_000_000, 500_000_000, 1_000_000_000, 2_000_000_000] {
        let clock = tsf(1, hz);
        // Multiply by two to represent half-nanosecond tick periods exactly
        // in the independent oracle; all selected frequencies divide 2GHz.
        let tick_half_ns = 2_000_000_000 / i128::from(hz);
        for anchor in [0_u64, 3, 10] {
            for scale in [1_u64, 2, 5] {
                for (lo, hi) in [(-8, -3), (-3, 4), (1, 3), (10, 17)] {
                    for (rlo, rhi) in [(-5, -1), (0, 0), (1, 6)] {
                        let time = CrossTime::new(at(clock, anchor), Interval::new(lo, hi)?);
                        let actual_lo = i128::from(anchor) * tick_half_ns + lo * 2;
                        let actual_hi = i128::from(anchor) * tick_half_ns + hi * 2;
                        let possible: Vec<_> = (0..100)
                            .filter(|count| {
                                let nominal = i128::from(*count) * i128::from(scale) * tick_half_ns;
                                nominal + rlo * 2 <= actual_hi && nominal + rhi * 2 >= actual_lo
                            })
                            .collect();
                        let result =
                            Counter::occurrence_window(time, nz(scale), Interval::new(rlo, rhi)?);
                        if let (Some(first), Some(last)) = (possible.first(), possible.last()) {
                            assert_eq!(result, Ok(*first..=*last));
                        } else {
                            assert_eq!(result, Err(Error::OutsideValidity));
                        }
                    }
                }
            }
        }
    }
    let clock = tsf(1, 1_000_000_000);
    assert_eq!(
        Counter::occurrence_window(
            CrossTime::new(at(clock, u64::MAX), Interval::new(-1, 5)?),
            nz(1),
            Interval::ZERO
        )?,
        u64::MAX - 1..=u64::MAX
    );
    assert_eq!(
        Counter::occurrence_window(
            CrossTime::new(at(clock, 0), Interval::new(-3, -1)?),
            nz(1),
            Interval::ZERO
        ),
        Err(Error::OutsideValidity)
    );
    Ok(())
}

#[test]
fn signed_interval_extrema_and_compensation_are_exact() -> Result<()> {
    assert_eq!(Interval::new(1, 0), Err(Error::Invalid));
    let full = Interval::new(i128::MIN, i128::MAX)?;
    assert_eq!(full.width(), u128::MAX);
    assert!(full.contains(i128::MIN));
    assert!(full.contains(i128::MAX));
    let anchor = at(tsf(1, 1_000_000_000), 0);
    let compensated = CrossTime::around(anchor, i64::MAX, u64::MAX).ns();
    assert_eq!(
        compensated.lower(),
        i128::from(i64::MAX) - i128::from(u64::MAX)
    );
    assert_eq!(
        compensated.upper(),
        i128::from(i64::MAX) + i128::from(u64::MAX)
    );
    Ok(())
}
