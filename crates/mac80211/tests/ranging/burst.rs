// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use wireless_mac80211::ranging::burst::{
    self, Disposition, Estimate, Evidence, Identity, Outcome, Path, PathReport, Plan, Policy,
    Provenance, Receipt, Sample, Selection, Unavailable,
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
            max_center_separation_ps: 300,
        },
    })
}
fn estimate(outcome: Outcome) -> Result<Estimate> {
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
    let bytes = f::wire(10, 210, [1, 2]);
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
    assert_eq!(result.bounded_rtt_ps(), Some(Bounds::new(4500, 5600)?));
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
    p.minimum_exchanges = nzsize(4);
    assert_eq!(
        run(&paths, &all, &ids, &p)?.0,
        Outcome::Unavailable(Unavailable::Coverage)
    );
    Ok(())
}
