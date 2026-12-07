// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use wireless_mac80211::ranging::burst::{
    self, Disposition, Estimate, Evidence, Identity, Outcome, Path, PathReport, Plan, Policy,
    PoolCenter, Provenance, Receipt, Sample, Selection, Unavailable,
};

fn nzsize(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap_or(NonZeroUsize::MIN)
}

fn sample(id: u64, chain: u64, rtt_ps: i64, uncertainty: Bounds) -> Result<Fixture> {
    // All arbitrary signed picoseconds are represented by the real
    // timestamp uncertainty/offset path, not a fabricated Measurement.
    let mut f = Fixture::new([0, 0, 20, 20])?;
    f.set_measurement(id);
    for i in [0, 1, 2, 3] {
        f.set_key(
            i,
            CalibrationKey {
                chains: nz(chain),
                ..f.keys[i]
            },
        );
    }
    f.observations[3].uncertainty_ps = Bounds::new(
        rtt_ps
            .checked_add(uncertainty.lower())
            .ok_or(Error::Overflow)?,
        rtt_ps
            .checked_add(uncertainty.upper())
            .ok_or(Error::Overflow)?,
    )?;
    Ok(f)
}

// For negative RTTs, express the signed difference with nonnegative
// individual elapsed intervals. The measurement owner remains authoritative.
fn signed_sample(id: u64, chain: u64, rtt_ps: i64, uncertainty: Bounds) -> Result<Fixture> {
    if rtt_ps >= 0 {
        return sample(id, chain, rtt_ps, uncertainty);
    }
    let mut f = sample(id, chain, 0, Bounds::point(0))?;
    f.observations[2].uncertainty_ps = Bounds::new(
        rtt_ps
            .checked_neg()
            .and_then(|v| v.checked_sub(uncertainty.upper()))
            .ok_or(Error::Overflow)?,
        rtt_ps
            .checked_neg()
            .and_then(|v| v.checked_sub(uncertainty.lower()))
            .ok_or(Error::Overflow)?,
    )?;
    Ok(f)
}

fn exchanges(fixtures: &[Fixture]) -> Result<Vec<Exchange<'_>>> {
    fixtures.iter().map(Fixture::exchange).collect()
}

fn ordinary<'a>(exchanges: &'a [Exchange<'a>]) -> Result<Vec<Measurement<'a>>> {
    exchanges
        .iter()
        .map(|ex| ex.measure(nz(1_000_000_000)))
        .collect()
}

fn evidence<'a>(measurements: &'a [Measurement<'a>]) -> Vec<Evidence<'a>> {
    measurements.iter().map(Evidence::Calibrated).collect()
}
fn receipt_set(entries: &[(u64, usize)]) -> Vec<Receipt> {
    entries
        .iter()
        .map(|&(measurement, path)| Receipt {
            measurement: nz(measurement),
            path,
        })
        .collect()
}
fn policy() -> Result<Policy> {
    Ok(Policy {
        minimum_inliers: nzsize(2),
        minimum_paths: nzsize(2),
        minimum_exchanges: nzsize(2),
        max_deviation_ps: Some(500),
        systematic_ps: Bounds::new(-200, 300)?,
        selection: Selection::Pooled {
            qualification: nz(99),
            center: PoolCenter::Median,
            max_center_separation_ps: 300,
        },
    })
}
const fn estimate(outcome: Outcome) -> Result<Estimate> {
    match outcome {
        Outcome::Estimate(value) => Ok(value),
        Outcome::Unavailable(_) => Err(Error::InsufficientEvidence),
    }
}
fn run(
    paths: &[Path<'_>],
    evidence: &[Evidence<'_>],
    ids: &[Receipt],
    policy: &Policy,
) -> Result<(Outcome, Vec<Sample>, Vec<PathReport>)> {
    let identity = Identity::from(paths.first().ok_or(Error::Invalid)?.representative().id());
    let mut work = vec![Sample::EMPTY; evidence.len()];
    let mut reports = vec![PathReport::EMPTY; paths.len()];
    let outcome = burst::estimate(
        &Plan {
            identity,
            receipts: ids,
            paths,
            policy,
        },
        evidence,
        &mut work,
        &mut reports,
    )?;
    for (i, s) in work.iter().enumerate() {
        assert_eq!(s.index(), i);
    }
    Ok((outcome, work, reports))
}

#[test]
fn pooled_unequal_counts_correlated_error_and_outlier() -> Result<()> {
    let fixtures = [
        (1, 1, 10_000),
        (2, 1, 10_100),
        (3, 1, 9_900),
        (4, 1, 99_000),
        (5, 2, 10_200),
        (6, 2, 10_300),
    ]
    .into_iter()
    .map(|(id, chain, value)| sample(id, chain, value, Bounds::new(-50, 80)?))
    .collect::<Result<Vec<_>>>()?;
    let ex = exchanges(&fixtures)?;
    let m = ordinary(&ex)?;
    let all = evidence(&m);
    let paths = [Path::new(all[0]), Path::new(all[4])];
    let ids = receipt_set(&[(1, 0), (2, 0), (3, 0), (4, 0), (5, 1), (6, 1)]);
    // Permute input: the result and per-input rejection mapping are invariant.
    let inputs = [all[4], all[3], all[2], all[0], all[5], all[1]];
    let (outcome, work, reports) = run(&paths, &inputs, &ids, &policy()?)?;
    let result = estimate(outcome)?;
    assert_eq!(result.provenance(), Provenance::Calibrated);
    assert_eq!(result.samples, 5);
    assert_eq!(result.center_ps, 10_115);
    assert_eq!(result.observed_ps, Bounds::new(9850, 10380)?);
    assert_eq!(result.bounded_rtt_ps(), Some(Bounds::new(9650, 10680)?));
    assert_eq!(result.selected_path, None);
    assert_eq!(reports[0].received, 4);
    assert_eq!(reports[0].unique, 4);
    assert_eq!(reports[0].inliers, 3);
    assert_eq!(reports[0].mad_ps, Some(100));
    assert_eq!(reports[0].center_ps, Some(10_015));
    assert_eq!(reports[1].inliers, 2);
    assert_eq!(work[1].disposition(), Disposition::Outlier);
    assert_eq!(work[1].path(), Some(0));
    assert_eq!(run(&paths, &all, &ids, &policy()?)?.0, outcome);
    Ok(())
}

#[test]
fn disagreement_requires_explicit_earliest_model_and_retains_adjustment() -> Result<()> {
    let f = [
        (1, 1, 10_000),
        (2, 1, 10_100),
        (3, 2, 30_000),
        (4, 2, 30_100),
    ]
    .into_iter()
    .map(|(id, chain, rtt)| sample(id, chain, rtt, Bounds::new(-30, 30)?))
    .collect::<Result<Vec<_>>>()?;
    let ex = exchanges(&f)?;
    let m = ordinary(&ex)?;
    let all = evidence(&m);
    let paths = [Path::new(all[2]), Path::new(all[0])];
    let ids = receipt_set(&[(1, 1), (2, 1), (3, 0), (4, 0)]);
    let mut p = policy()?;
    assert_eq!(
        run(&paths, &all, &ids, &p)?.0,
        Outcome::Unavailable(Unavailable::Disagreement)
    );
    p.selection = Selection::Earliest {
        qualification: nz(123),
        selection_adjustment_ps: Bounds::new(-100, 600)?,
    };
    let (outcome, _, reports) = run(&paths, &all, &ids, &p)?;
    let result = estimate(outcome)?;
    assert_eq!(result.selected_path, Some(1));
    assert_eq!(result.center_ps, 10_050);
    assert_eq!(result.samples, 2);
    assert_eq!(result.usable_paths, 2);
    assert_eq!(reports[0].center_ps, Some(30_050));
    assert_eq!(result.bounded_rtt_ps(), Some(Bounds::new(9670, 11030)?));
    assert_eq!(result.selection_adjustment_ps, Bounds::new(-100, 600)?);
    Ok(())
}

#[test]
fn foreign_unadmitted_duplicates_and_changed_generation_are_explicit() -> Result<()> {
    let mut f = [
        (1, 1),
        (2, 1),
        (3, 2),
        (4, 2),
        (5, 1),
        (6, 1),
        (7, 1),
        (2, 1),
        (1, 2),
    ]
    .into_iter()
    .map(|(id, chain)| sample(id, chain, 10000, Bounds::point(0)))
    .collect::<Result<Vec<_>>>()?;
    f[4].id.session = nz(900);
    let foreign_id = f[4].id;
    for obs in &mut f[4].observations {
        obs.exchange = foreign_id;
    }
    let changed = f[6].keys[0];
    f[6].set_key(
        0,
        CalibrationKey {
            generation: nz(55),
            ..changed
        },
    );
    let changed = f[6].keys[3];
    f[6].set_key(
        3,
        CalibrationKey {
            generation: nz(55),
            ..changed
        },
    );
    let ex = exchanges(&f)?;
    let m = ordinary(&ex)?;
    let all = evidence(&m);
    let paths = [Path::new(all[0]), Path::new(all[2])];
    let ids = receipt_set(&[(1, 0), (2, 0), (3, 1), (4, 1), (5, 0), (7, 0)]);
    let (outcome, work, reports) = run(&paths, &all, &ids, &policy()?)?;
    assert_eq!(outcome, Outcome::Unavailable(Unavailable::Coverage));
    assert_eq!(reports[0].inliers, 1);
    assert_eq!(reports[1].inliers, 2);
    for (index, want) in [
        (0, Disposition::Inlier),
        (1, Disposition::Duplicate),
        (4, Disposition::Foreign),
        (5, Disposition::Unadmitted),
        (6, Disposition::UnknownPath),
        (7, Disposition::Duplicate),
        (8, Disposition::Unadmitted),
    ] {
        assert_eq!(work[index].disposition(), want);
    }
    // A duplicated declaration is a configuration error, not another path.
    assert_eq!(
        run(&[paths[0], paths[0]], &all, &ids, &policy()?),
        Err(Error::Identity)
    );
    assert_eq!(
        run(&paths, &all, &receipt_set(&[(2, 0), (1, 0)]), &policy()?),
        Err(Error::Invalid)
    );
    Ok(())
}

#[test]
fn missing_path_negative_range_and_majority_gate() -> Result<()> {
    let f = [(1, 1, -5000), (2, 1, -5100), (3, 2, -5000), (4, 1, -10000)]
        .into_iter()
        .map(|(id, chain, value)| signed_sample(id, chain, value, Bounds::point(0)))
        .collect::<Result<Vec<_>>>()?;
    let ex = exchanges(&f)?;
    let m = ordinary(&ex)?;
    let all = evidence(&m);
    let paths = [Path::new(all[0]), Path::new(all[2])];
    let ids = receipt_set(&[(1, 0), (2, 0), (3, 1), (4, 0)]);
    let mut p = policy()?;
    let input = [all[0], all[1], all[3]];
    let (outcome, _, reports) = run(&paths, &input, &ids, &p)?;
    assert_eq!(outcome, Outcome::Unavailable(Unavailable::Coverage));
    assert_eq!(reports[1], PathReport::EMPTY);
    p.minimum_paths = NonZeroUsize::MIN;
    let result = estimate(run(&paths, &input, &ids, &p)?.0)?;
    assert_eq!(result.center_ps, -5050);
    assert_eq!(result.bounded_rtt_ps(), Some(Bounds::new(-5300, -4700)?));
    let range = result
        .bounded_distance_mm()?
        .ok_or(Error::InsufficientEvidence)?;
    assert!(range.upper() < 0);
    p.max_deviation_ps = Some(0);
    assert_eq!(
        run(&paths, &input, &ids, &p)?.0,
        Outcome::Unavailable(Unavailable::Coverage)
    );
    Ok(())
}

#[test]
fn calibrated_and_peer_claimed_bounds_never_pool_or_promote_nominal() -> Result<()> {
    use super::peer_feedback as f;
    use wireless_mac80211::ranging::peer::PeerRate;
    let mut a = f::fixture()?;
    let mut b = f::fixture()?;
    a.set_measurement(1);
    b.set_measurement(2);
    let bytes = f::wire(1000, 21_000, [7, 8]);
    let ma = f::measure(&a, &f::report(&bytes, f::capture(a.id))?, PeerRate::Unknown)?;
    let mb = f::measure(
        &b,
        &f::report(&bytes, f::capture(b.id))?,
        PeerRate::Bounded {
            id: b.id,
            source: nz(99),
            error_ppb: 0,
        },
    )?;
    let inputs = [Evidence::Peer(&ma), Evidence::Peer(&mb)];
    let paths = inputs.map(Path::new);
    let ids = receipt_set(&[(1, 0), (2, 1)]);
    let mut p = policy()?;
    p.minimum_inliers = NonZeroUsize::MIN;
    p.minimum_exchanges = NonZeroUsize::MIN;
    assert_eq!(
        run(&paths, &inputs, &ids, &p)?.0,
        Outcome::Unavailable(Unavailable::Incompatible)
    );
    p.minimum_paths = NonZeroUsize::MIN;
    let result = estimate(run(&paths[..1], &inputs[..1], &receipt_set(&[(1, 0)]), &p)?.0)?;
    assert_eq!(result.provenance(), Provenance::PeerNominal);
    assert_eq!(result.bounded_rtt_ps(), None);
    assert_eq!(result.bounded_distance_mm()?, None);
    assert_eq!(result.diagnostic_rtt_ps(), Bounds::new(4800, 5300)?);
    let result = estimate(run(&paths[1..], &inputs[1..], &receipt_set(&[(2, 0)]), &p)?.0)?;
    assert_eq!(result.provenance(), Provenance::PeerBounded);
    assert_eq!(result.bounded_rtt_ps(), Some(Bounds::new(4608, 5492)?));
    let mut calibrated = sample(3, 1, 5000, Bounds::point(0))?;
    for i in [0, 1, 2, 3] {
        calibrated.set_key(
            i,
            CalibrationKey {
                mode: Mode::Ftm,
                ..calibrated.keys[i]
            },
        );
    }
    let ex = calibrated.exchange()?;
    let mc = ex.measure(nz(100_000))?;
    let mixed = [Evidence::Peer(&mb), Evidence::Calibrated(&mc)];
    let paths = mixed.map(Path::new);
    p.minimum_paths = nzsize(2);
    assert_eq!(
        run(&paths, &mixed, &receipt_set(&[(2, 0), (3, 1)]), &p)?.0,
        Outcome::Unavailable(Unavailable::Incompatible)
    );
    Ok(())
}

#[test]
fn same_exchange_distinct_antenna_receipts_share_one_pooled_weight() -> Result<()> {
    let f = [(1, 1, 1000), (1, 2, 1010), (2, 1, 1100), (3, 1, 1100)]
        .into_iter()
        .map(|(id, chain, rtt)| sample(id, chain, rtt, Bounds::new(-20, 20)?))
        .collect::<Result<Vec<_>>>()?;
    let ex = exchanges(&f)?;
    let m = ordinary(&ex)?;
    let all = evidence(&m);
    let paths = [Path::new(all[0]), Path::new(all[1])];
    let ids = receipt_set(&[(1, 0), (1, 1), (2, 0), (3, 0)]);
    let mut p = policy()?;
    p.minimum_inliers = NonZeroUsize::MIN;
    p.minimum_exchanges = nzsize(3);
    let (outcome, work, reports) = run(&paths, &all, &ids, &p)?;
    let result = estimate(outcome)?;
    // A flat four-sample median would be 1055, over-weighting exchange 1.
    // Medians per exchange are 1005, 1100, 1100; pooled center is 1100.
    assert_eq!(result.center_ps, 1100);
    assert_eq!(result.samples, 4);
    assert_eq!(result.exchanges, 3);
    assert_eq!(result.bounded_rtt_ps(), Some(Bounds::new(780, 1420)?));
    assert_eq!(reports[0].inliers, 3);
    assert_eq!(reports[1].inliers, 1);
    assert!(work.iter().all(|s| s.disposition() == Disposition::Inlier));
    p.selection = Selection::Pooled {
        qualification: nz(99),
        center: PoolCenter::Mean,
        max_center_separation_ps: 300,
    };
    let mean = estimate(run(&paths, &all, &ids, &p)?.0)?;
    assert_eq!(mean.center_ps, 1068);
    assert_eq!(mean.bounded_rtt_ps(), result.bounded_rtt_ps());
    p.minimum_exchanges = nzsize(4);
    assert_eq!(
        run(&paths, &all, &ids, &p)?.0,
        Outcome::Unavailable(Unavailable::Coverage)
    );
    Ok(())
}

#[test]
fn signed_integer_limits_and_compensating_systematic_corrections() -> Result<()> {
    let mut low = Fixture::with_counters(
        [0; 4],
        Counter::new(domain(radio(1), 21, 1_000_000_000), 64, 0)?,
        Counter::new(domain(radio(2), 22, 1_000_000_000), 64, 0)?,
    )?;
    low.set_measurement(1);
    low.observations[2].uncertainty_ps = Bounds::point(i64::MAX);
    low.observations[3].uncertainty_ps = Bounds::new(-1, 0)?;
    let mut high = Fixture::with_counters(
        [0; 4],
        Counter::new(domain(radio(1), 21, 1_000_000_000), 64, 0)?,
        Counter::new(domain(radio(2), 22, 1_000_000_000), 64, 0)?,
    )?;
    high.set_measurement(2);
    high.observations[3].uncertainty_ps = Bounds::point(i64::MAX);
    let ex = [low.exchange()?, high.exchange()?];
    let measurements = [
        ex[0].measure(nz(i64::MAX.unsigned_abs()))?,
        ex[1].measure(nz(i64::MAX.unsigned_abs()))?,
    ];
    assert_eq!(measurements[0].rtt_ps(), Bounds::new(i64::MIN, -i64::MAX)?);
    assert_eq!(measurements[1].rtt_ps(), Bounds::point(i64::MAX));
    let all = [
        Evidence::Calibrated(&measurements[0]),
        Evidence::Calibrated(&measurements[1]),
    ];
    let paths = [Path::new(all[0])];
    let ids = receipt_set(&[(1, 0), (2, 0)]);
    let mut p = policy()?;
    p.minimum_paths = NonZeroUsize::MIN;
    p.systematic_ps = Bounds::point(0);
    p.max_deviation_ps = None;
    let (outcome, _, reports) = run(&paths, &all, &ids, &p)?;
    let result = estimate(outcome)?;
    assert_eq!(result.center_ps, 0);
    assert_eq!(reports[0].mad_ps, Some(i64::MAX.unsigned_abs()));
    assert_eq!(
        result.bounded_rtt_ps(),
        Some(Bounds::new(i64::MIN, i64::MAX)?)
    );
    let distance = result
        .bounded_distance_mm()?
        .ok_or(Error::InsufficientEvidence)?;
    assert!(distance.lower() < 0 && distance.upper() > 0);
    p.systematic_ps = Bounds::point(1);
    assert_eq!(run(&paths, &all, &ids, &p), Err(Error::Overflow));
    p.minimum_inliers = NonZeroUsize::MIN;
    p.minimum_exchanges = NonZeroUsize::MIN;
    p.systematic_ps = Bounds::point(i64::MAX);
    p.selection = Selection::Earliest {
        qualification: nz(99),
        selection_adjustment_ps: Bounds::point(-i64::MAX),
    };
    let result = estimate(run(&paths, &all[1..], &ids, &p)?.0)?;
    assert_eq!(result.bounded_rtt_ps(), Some(Bounds::point(i64::MAX)));
    Ok(())
}

#[test]
fn known_but_incompatible_generation_or_clock_does_not_pool() -> Result<()> {
    let a = sample(1, 1, 1000, Bounds::point(0))?;
    let mut changed = sample(2, 2, 1000, Bounds::point(0))?;
    for i in [0, 3] {
        changed.set_key(
            i,
            CalibrationKey {
                generation: nz(88),
                ..changed.keys[i]
            },
        );
    }
    let mut reset = sample(3, 2, 1000, Bounds::point(0))?;
    let new_clock = Counter::new(domain(radio(1), 99, 10_000_000_000), 48, 0)?;
    for i in [0, 3] {
        reset.observations[i].counter = new_clock;
        reset.observations[i].reported.clock = new_clock.domain().clock;
    }
    let f = [a, changed, reset];
    let ex = exchanges(&f)?;
    let m = ordinary(&ex)?;
    let all = evidence(&m);
    let mut p = policy()?;
    p.minimum_inliers = NonZeroUsize::MIN;
    for i in [1, 2] {
        let paths = [Path::new(all[0]), Path::new(all[i])];
        let inputs = [all[0], all[i]];
        let ids = receipt_set(&[(1, 0), (all[i].id().measurement.get(), 1)]);
        assert_eq!(
            run(&paths, &inputs, &ids, &p)?.0,
            Outcome::Unavailable(Unavailable::Incompatible)
        );
    }
    Ok(())
}

#[test]
fn changing_rate_uncertainty_is_not_a_clock_reincarnation() -> Result<()> {
    let first = sample(1, 1, 1000, Bounds::point(0))?;
    let mut second = sample(2, 1, 1000, Bounds::point(0))?;
    let counter = Counter::new(domain(radio(1), 21, 10_000_000_000), 48, 100_000)?;
    for i in [0, 3] {
        second.observations[i].counter = counter;
    }
    let fixtures = [first, second];
    let ex = exchanges(&fixtures)?;
    let measurements = ordinary(&ex)?;
    let all = evidence(&measurements);
    let paths = [Path::new(all[0])];
    let ids = receipt_set(&[(1, 0), (2, 0)]);
    let mut config = policy()?;
    config.minimum_paths = NonZeroUsize::MIN;
    config.systematic_ps = Bounds::point(0);
    let result = estimate(run(&paths, &all, &ids, &config)?.0)?;
    assert_eq!(result.samples, 2);
    let bounded = measurements[1].rtt_ps();
    assert!(bounded.lower() < 1000 && bounded.upper() > 1000);
    assert_eq!(result.bounded_rtt_ps(), Some(bounded));
    Ok(())
}

#[test]
fn bounded_storage_and_exact_receipt_plan_validation() -> Result<()> {
    let fixture = sample(1, 1, 1000, Bounds::point(0))?;
    let exchange = fixture.exchange()?;
    let measured = exchange.measure(nz(100_000))?;
    let inputs = [Evidence::Calibrated(&measured)];
    let paths = inputs.map(Path::new);
    let receipts = receipt_set(&[(1, 0)]);
    let mut config = policy()?;
    config.minimum_inliers = NonZeroUsize::MIN;
    config.minimum_paths = NonZeroUsize::MIN;
    config.minimum_exchanges = NonZeroUsize::MIN;
    let plan = Plan {
        identity: Identity::from(fixture.id),
        receipts: &receipts,
        paths: &paths,
        policy: &config,
    };
    let mut work = [Sample::EMPTY; 2];
    let mut reports = [PathReport::EMPTY; 2];
    assert_eq!(
        burst::estimate(&plan, &inputs, &mut [], &mut reports),
        Err(Error::InsufficientEvidence)
    );
    assert_eq!(
        burst::estimate(&plan, &inputs, &mut work, &mut []),
        Err(Error::InsufficientEvidence)
    );
    let invalid = [Receipt {
        measurement: nz(1),
        path: 1,
    }];
    assert_eq!(
        burst::estimate(
            &Plan {
                receipts: &invalid,
                ..plan
            },
            &inputs,
            &mut work,
            &mut reports
        ),
        Err(Error::Invalid)
    );
    let duplicate = [receipts[0]; 2];
    assert_eq!(
        burst::estimate(
            &Plan {
                receipts: &duplicate,
                ..plan
            },
            &inputs,
            &mut work,
            &mut reports
        ),
        Err(Error::Invalid)
    );
    assert_eq!(
        burst::estimate(&plan, &[], &mut work, &mut reports)?,
        Outcome::Unavailable(Unavailable::Coverage)
    );
    assert_eq!(reports, [PathReport::EMPTY; 2]);
    assert!(matches!(
        burst::estimate(&plan, &inputs, &mut work, &mut reports)?,
        Outcome::Estimate(_)
    ));
    assert_eq!(work[1], Sample::EMPTY);
    assert_eq!(reports[1], PathReport::EMPTY);
    Ok(())
}

fn host_exchange<'a>(
    fixture: &'a Fixture,
    calibration: &'a Calibration<'a>,
) -> Result<Exchange<'a>> {
    let [a, b, c, d] = &fixture.observations;
    let [ka, kb, kc, kd] = &fixture.keys;
    Exchange::new(
        fixture.id,
        fixture.peer_radio,
        Timestamp::qualify(a, ka, Some(calibration))?,
        Timestamp::qualify(b, kb, None)?,
        Timestamp::qualify(c, kc, None)?,
        Timestamp::qualify(d, kd, None)?,
    )
}

#[test]
fn same_host_calibration_stage_set_ignores_storage_order_not_coefficients() -> Result<()> {
    let mut first = sample(1, 1, 1000, Bounds::point(0))?;
    let mut second = sample(2, 1, 1000, Bounds::point(0))?;
    let mut changed = sample(3, 1, 1000, Bounds::point(0))?;
    for f in [&mut first, &mut second, &mut changed] {
        f.observations[0].state = ReportState::Raw;
    }
    let base = Contribution {
        stage: Stage::Base,
        correction_ps: Bounds::point(-20),
    };
    let chain = Contribution {
        stage: Stage::Chain,
        correction_ps: Bounds::point(-30),
    };
    let stages = [base, chain];
    let reordered = [chain, base];
    // Same sum is insufficient: actual stage evidence changed.
    let different = [
        Contribution {
            correction_ps: Bounds::point(-10),
            ..base
        },
        Contribution {
            correction_ps: Bounds::point(-40),
            ..chain
        },
    ];
    let ca = Calibration::new(first.keys[0], &stages)?;
    let cb = Calibration::new(second.keys[0], &reordered)?;
    let cc = Calibration::new(changed.keys[0], &different)?;
    let ex = [
        host_exchange(&first, &ca)?,
        host_exchange(&second, &cb)?,
        host_exchange(&changed, &cc)?,
    ];
    let measurements = ordinary(&ex)?;
    let all = evidence(&measurements);
    let paths = [Path::new(all[0])];
    let ids = receipt_set(&[(1, 0), (2, 0), (3, 0)]);
    let mut config = policy()?;
    config.minimum_paths = NonZeroUsize::MIN;
    let (outcome, work, reports) = run(&paths, &all, &ids, &config)?;
    assert_eq!(estimate(outcome)?.samples, 2);
    assert_eq!(reports[0].received, 2);
    assert_eq!(work[2].disposition(), Disposition::UnknownPath);
    Ok(())
}

#[test]
fn exact_half_population_is_not_a_qualified_path() -> Result<()> {
    let fixtures = [1000, 1100, 1200, 1300]
        .into_iter()
        .zip(1..)
        .map(|(rtt, id)| sample(id, 1, rtt, Bounds::point(0)))
        .collect::<Result<Vec<_>>>()?;
    let ex = exchanges(&fixtures)?;
    let m = ordinary(&ex)?;
    let all = evidence(&m);
    let paths = [Path::new(all[0])];
    let ids = receipt_set(&[(1, 0), (2, 0), (3, 0), (4, 0)]);
    let mut p = policy()?;
    p.minimum_paths = NonZeroUsize::MIN;
    p.max_deviation_ps = Some(50);
    let (outcome, work, reports) = run(&paths, &all, &ids, &p)?;
    assert_eq!(outcome, Outcome::Unavailable(Unavailable::Coverage));
    assert_eq!(reports[0].median_ps, Some(1150));
    assert_eq!(reports[0].mad_ps, Some(100));
    assert_eq!(reports[0].inliers, 2);
    assert!(!reports[0].usable);
    assert_eq!(work[0].disposition(), Disposition::Outlier);
    assert_eq!(work[1].disposition(), Disposition::Inlier);
    assert_eq!(work[2].disposition(), Disposition::Inlier);
    assert_eq!(work[3].disposition(), Disposition::Outlier);
    p.max_deviation_ps = Some(150);
    let result = estimate(run(&paths, &all, &ids, &p)?.0)?;
    assert_eq!(result.center_ps, 1150);
    assert_eq!(result.samples, 4);
    assert_eq!(result.observed_ps, Bounds::new(1000, 1300)?);
    Ok(())
}

// The population is constructed around a known centre; no sorting,
// grouping, or estimator reference implementation computes the expectations.
fn balanced_burst(
    pairs: u64,
    center: i64,
    uncertainty: i64,
) -> Result<(Vec<Fixture>, Vec<Receipt>)> {
    let mut fixtures = Vec::new();
    let mut receipts = Vec::new();
    for id in 1..=2 * pairs + 1 {
        let outlier = id == 2 * pairs + 1;
        let value = center
            + if outlier {
                10_000
            } else if id.is_multiple_of(2) {
                100
            } else {
                -100
            };
        let paths = if outlier {
            &[0, 1, 2][..]
        } else if id.is_multiple_of(2) {
            &[0, 1][..]
        } else {
            &[0, 2][..]
        };
        for &path in paths {
            fixtures.push(signed_sample(
                id,
                1 << path,
                value,
                Bounds::new(-uncertainty, uncertainty)?,
            )?);
            receipts.push(Receipt {
                measurement: nz(id),
                path,
            });
        }
    }
    Ok((fixtures, receipts))
}

fn permute(order: &mut [usize], state: &mut u64) -> Result<()> {
    for i in (1..order.len()).rev() {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let span = u64::try_from(i + 1).map_err(|_| Error::Overflow)?;
        let j = usize::try_from((*state >> 24) % span).map_err(|_| Error::Overflow)?;
        order.swap(i, j);
    }
    Ok(())
}

fn check_balanced_burst(pairs: u64, center: i64, uncertainty: i64) -> Result<Bounds> {
    let (fixtures, ids) = balanced_burst(pairs, center, uncertainty)?;
    let ex = exchanges(&fixtures)?;
    let m = ordinary(&ex)?;
    let all = evidence(&m);
    // First odd exchange occurs on paths zero and two; first even exchange
    // occurs on paths zero and one. Representatives are not extra samples.
    let paths = [Path::new(all[0]), Path::new(all[3]), Path::new(all[1])];
    let count = usize::try_from(pairs).map_err(|_| Error::Overflow)?;
    let mut p = policy()?;
    p.minimum_paths = nzsize(3);
    p.minimum_exchanges = nzsize(2 * count);
    p.max_deviation_ps = Some(200);
    p.selection = Selection::Pooled {
        qualification: nz(99),
        center: PoolCenter::Median,
        max_center_separation_ps: 200,
    };
    let observed = Bounds::new(center - 100 - uncertainty, center + 100 + uncertainty)?;
    let expected = Bounds::new(observed.lower() - 200, observed.upper() + 300)?;
    let (baseline, _, reports) = run(&paths, &all, &ids, &p)?;
    let result = estimate(baseline)?;
    assert_eq!(result.center_ps, center);
    assert_eq!(result.samples, 4 * count);
    assert_eq!(result.exchanges, 2 * count);
    assert_eq!(result.usable_paths, 3);
    assert_eq!(result.observed_ps, observed);
    assert_eq!(result.bounded_rtt_ps(), Some(expected));
    assert_eq!(reports[0].median_ps, Some(center + 100));
    assert_eq!(reports[0].mad_ps, Some(200));
    assert_eq!(reports[0].center_ps, Some(center));
    for (report, inliers) in reports.iter().zip([2 * count, count, count]) {
        assert!(report.usable);
        assert_eq!(report.received, inliers + 1);
        assert_eq!(report.unique, inliers + 1);
        assert_eq!(report.inliers, inliers);
    }

    let mut order = (0..all.len()).collect::<Vec<_>>();
    let mut state = 0x2700_2620_2680_021a;
    for _ in 0..256 {
        permute(&mut order, &mut state)?;
        let input = order.iter().map(|&i| all[i]).collect::<Vec<_>>();
        let (actual, work, actual_reports) = run(&paths, &input, &ids, &p)?;
        assert_eq!(actual, baseline);
        assert_eq!(actual_reports, reports);
        for (record, &index) in work.iter().zip(&order) {
            let receipt = ids[index];
            let disposition = if receipt.measurement.get() == 2 * pairs + 1 {
                Disposition::Outlier
            } else {
                Disposition::Inlier
            };
            assert_eq!(record.disposition(), disposition);
            assert_eq!(record.path(), Some(receipt.path));
        }
    }

    // The same analytic population gives equal mean and median of unique
    // exchanges; tightening either coverage or path agreement must reject.
    p.selection = Selection::Pooled {
        qualification: nz(99),
        center: PoolCenter::Mean,
        max_center_separation_ps: 200,
    };
    let mean = estimate(run(&paths, &all, &ids, &p)?.0)?;
    assert_eq!(mean.center_ps, center);
    assert_eq!(mean.bounded_rtt_ps(), Some(expected));
    p.minimum_exchanges = nzsize(2 * count + 1);
    assert_eq!(
        run(&paths, &all, &ids, &p)?.0,
        Outcome::Unavailable(Unavailable::Coverage)
    );
    p.minimum_exchanges = nzsize(2 * count);
    p.selection = Selection::Pooled {
        qualification: nz(99),
        center: PoolCenter::Median,
        max_center_separation_ps: 199,
    };
    assert_eq!(
        run(&paths, &all, &ids, &p)?.0,
        Outcome::Unavailable(Unavailable::Disagreement)
    );

    p.selection = Selection::Earliest {
        qualification: nz(99),
        selection_adjustment_ps: Bounds::new(-50, 100)?,
    };
    p.minimum_exchanges = nzsize(count);
    let earliest = estimate(run(&paths, &all, &ids, &p)?.0)?;
    assert_eq!(earliest.selected_path, Some(2));
    assert_eq!(earliest.center_ps, center - 100);
    assert_eq!(earliest.exchanges, count);
    assert_eq!(
        earliest.bounded_rtt_ps(),
        Some(Bounds::new(
            center - 350 - uncertainty,
            center + 300 + uncertainty
        )?)
    );
    Ok(expected)
}

#[test]
fn large_bursts_preserve_unique_weighting_order_and_systematic_bounds() -> Result<()> {
    // Includes more than 31 unique samples per path, signed RTTs and an
    // independently widened uncertainty envelope with unchanged centre.
    let narrow = check_balanced_burst(32, 10_000, 40)?;
    let wide = check_balanced_burst(32, 10_000, 80)?;
    assert_eq!(wide.lower(), narrow.lower() - 40);
    assert_eq!(wide.upper(), narrow.upper() + 40);
    assert_eq!(
        check_balanced_burst(64, -10_000, 40)?,
        Bounds::new(-10_340, -9560)?
    );
    Ok(())
}
