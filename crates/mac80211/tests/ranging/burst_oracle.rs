// SPDX-License-Identifier: GPL-2.0-only
//! Independent, deliberately simple allocating oracle for the bounded runtime.
//! This is not a vendor algorithm or a physical ranging experiment.

use super::*;
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
struct Point {
    receipt: Receipt,
    bounds: Bounds,
}

struct Random(u64);
impl Random {
    const fn next(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        (self.0 >> 24) % n
    }
}

fn median(mut values: Vec<i64>) -> Result<i64> {
    values.sort_unstable();
    let high = *values
        .get(values.len() / 2)
        .ok_or(Error::InsufficientEvidence)?;
    if values.len().is_multiple_of(2) {
        let low = values[values.len() / 2 - 1];
        i64::try_from(i128::midpoint(i128::from(low), i128::from(high)))
            .map_err(|_| Error::Overflow)
    } else {
        Ok(high)
    }
}

fn median_deviation(points: &[Point], center: i64) -> Result<u64> {
    let mut deviations = points
        .iter()
        .map(|p| (i128::from(p.bounds.midpoint()) - i128::from(center)).unsigned_abs())
        .collect::<Vec<_>>();
    deviations.sort_unstable();
    let high = *deviations
        .get(deviations.len() / 2)
        .ok_or(Error::InsufficientEvidence)?;
    let value = if deviations.len().is_multiple_of(2) {
        u128::midpoint(deviations[deviations.len() / 2 - 1], high)
    } else {
        high
    };
    u64::try_from(value).map_err(|_| Error::Overflow)
}

fn envelope(points: &[Point]) -> Result<Bounds> {
    Bounds::new(
        points
            .iter()
            .map(|p| p.bounds.lower())
            .min()
            .ok_or(Error::InsufficientEvidence)?,
        points
            .iter()
            .map(|p| p.bounds.upper())
            .max()
            .ok_or(Error::InsufficientEvidence)?,
    )
}
fn point_median(points: &[Point]) -> Result<i64> {
    median(points.iter().map(|p| p.bounds.midpoint()).collect())
}

fn reference_path(
    points: &[Point],
    path: usize,
    policy: &Policy,
) -> Result<(PathReport, Vec<Point>)> {
    let local = points
        .iter()
        .filter(|p| p.receipt.path == path)
        .copied()
        .collect::<Vec<_>>();
    if local.is_empty() {
        return Ok((PathReport::EMPTY, Vec::new()));
    }
    let center = point_median(&local)?;
    let mad = median_deviation(&local, center)?;
    let accepted = local
        .iter()
        .filter(|p| {
            policy.max_deviation_ps.is_none_or(|max| {
                (i128::from(p.bounds.midpoint()) - i128::from(center)).unsigned_abs()
                    <= u128::from(max)
            })
        })
        .copied()
        .collect::<Vec<_>>();
    let report = PathReport {
        received: local.len(),
        unique: local.len(),
        inliers: accepted.len(),
        median_ps: Some(center),
        mad_ps: Some(mad),
        center_ps: if accepted.is_empty() {
            None
        } else {
            Some(point_median(&accepted)?)
        },
        observed_ps: if accepted.is_empty() {
            None
        } else {
            Some(envelope(&accepted)?)
        },
        usable: accepted.len() >= policy.minimum_inliers.get() && accepted.len() * 2 > local.len(),
    };
    Ok((report, accepted))
}

fn group_center(points: &[Point], method: PoolCenter) -> Result<(i64, usize)> {
    let mut groups = BTreeMap::<NonZeroU64, Vec<i64>>::new();
    for p in points {
        groups
            .entry(p.receipt.measurement)
            .or_default()
            .push(p.bounds.midpoint());
    }
    let count = groups.len();
    let centers = groups
        .into_values()
        .map(median)
        .collect::<Result<Vec<_>>>()?;
    let center = match method {
        PoolCenter::Median => median(centers)?,
        PoolCenter::Mean => {
            let sum = centers.into_iter().map(i128::from).sum::<i128>();
            i64::try_from(sum / i128::try_from(count).map_err(|_| Error::Overflow)?)
                .map_err(|_| Error::Overflow)?
        }
    };
    Ok((center, count))
}

fn compare_estimate(
    outcome: Outcome,
    reports: &[PathReport],
    points: &[Point],
    policy: &Policy,
) -> Result<()> {
    let mut centers = reports
        .iter()
        .enumerate()
        .filter(|(_, r)| r.usable)
        .map(|(index, r)| Ok((r.center_ps.ok_or(Error::InsufficientEvidence)?, index)))
        .collect::<Result<Vec<_>>>()?;
    if centers.len() < policy.minimum_paths.get() {
        assert_eq!(outcome, Outcome::Unavailable(Unavailable::Coverage));
        return Ok(());
    }
    centers.sort_unstable();
    let &(low, earliest) = centers.first().ok_or(Error::InsufficientEvidence)?;
    let &(high, _) = centers.last().ok_or(Error::InsufficientEvidence)?;
    let (selected, adjustment, method) = match policy.selection {
        Selection::Pooled {
            max_center_separation_ps,
            center,
            ..
        } => {
            if (i128::from(high) - i128::from(low)).unsigned_abs()
                > u128::from(max_center_separation_ps)
            {
                assert_eq!(outcome, Outcome::Unavailable(Unavailable::Disagreement));
                return Ok(());
            }
            (None, Bounds::point(0), center)
        }
        Selection::Earliest {
            selection_adjustment_ps,
            ..
        } => (Some(earliest), selection_adjustment_ps, PoolCenter::Median),
    };
    let accepted = points
        .iter()
        .filter(|p| reports[p.receipt.path].usable && selected.is_none_or(|i| i == p.receipt.path))
        .copied()
        .collect::<Vec<_>>();
    let (center, exchanges) = group_center(&accepted, method)?;
    if exchanges < policy.minimum_exchanges.get() {
        assert_eq!(outcome, Outcome::Unavailable(Unavailable::Coverage));
        return Ok(());
    }
    let actual = estimate(outcome)?;
    let observed = envelope(&accepted)?;
    let expected = Bounds::new(
        observed.lower() + policy.systematic_ps.lower() + adjustment.lower(),
        observed.upper() + policy.systematic_ps.upper() + adjustment.upper(),
    )?;
    assert_eq!(actual.center_ps, center);
    assert_eq!(actual.observed_ps, observed);
    assert_eq!(actual.bounded_rtt_ps(), Some(expected));
    assert_eq!(actual.samples, accepted.len());
    assert_eq!(actual.exchanges, exchanges);
    assert_eq!(actual.usable_paths, centers.len());
    assert_eq!(actual.selected_path, selected);
    Ok(())
}

fn compare(
    paths: &[Path<'_>],
    inputs: &[Evidence<'_>],
    receipts: &[Receipt],
    points: &[Point],
    policy: &Policy,
) -> Result<()> {
    let (outcome, work, reports) = run(paths, inputs, receipts, policy)?;
    let mut accepted = Vec::new();
    for (index, report) in reports.iter().enumerate() {
        let (expected, local) = reference_path(points, index, policy)?;
        assert_eq!(*report, expected);
        accepted.extend(local);
    }
    // Inputs are uniquely admitted, so only gate rejections are possible.
    // The oracle deliberately uses a linear scan instead of the native sort.
    for (record, point) in work.iter().zip(points) {
        assert_eq!(record.path(), Some(point.receipt.path));
        assert_eq!(record.diagnostic_rtt_ps(), point.bounds);
        let expected = if accepted.iter().any(|p| p.receipt == point.receipt) {
            Disposition::Inlier
        } else {
            Disposition::Outlier
        };
        assert_eq!(record.disposition(), expected);
    }
    compare_estimate(outcome, &reports, &accepted, policy)
}

fn generate(
    random: &mut Random,
    path_count: usize,
    count: u64,
) -> Result<(Vec<Fixture>, Vec<Receipt>)> {
    let mut fixtures = Vec::new();
    let mut receipts = Vec::new();
    for id in 1..=count {
        for path in 0..path_count {
            if id != 1 && random.next(3) == 0 {
                continue;
            }
            let rtt = i64::try_from(random.next(3001)).map_err(|_| Error::Overflow)? - 1500;
            let lo = i64::try_from(random.next(101)).map_err(|_| Error::Overflow)?;
            let hi = i64::try_from(random.next(101)).map_err(|_| Error::Overflow)?;
            fixtures.push(signed_sample(id, 1 << path, rtt, Bounds::new(-lo, hi)?)?);
            receipts.push(Receipt {
                measurement: nz(id),
                path,
            });
        }
    }
    Ok((fixtures, receipts))
}

fn random_policy(random: &mut Random, path_count: u64) -> Result<Policy> {
    Ok(Policy {
        minimum_inliers: nzsize(usize::try_from(1 + random.next(5)).map_err(|_| Error::Overflow)?),
        minimum_paths: nzsize(
            usize::try_from(1 + random.next(path_count)).map_err(|_| Error::Overflow)?,
        ),
        minimum_exchanges: nzsize(
            usize::try_from(1 + random.next(12)).map_err(|_| Error::Overflow)?,
        ),
        max_deviation_ps: if random.next(5) == 0 {
            None
        } else {
            Some(random.next(1600))
        },
        systematic_ps: Bounds::new(-200, 300)?,
        selection: if random.next(2) == 0 {
            Selection::Pooled {
                qualification: nz(99),
                center: if random.next(2) == 0 {
                    PoolCenter::Median
                } else {
                    PoolCenter::Mean
                },
                max_center_separation_ps: random.next(2000),
            }
        } else {
            Selection::Earliest {
                qualification: nz(99),
                selection_adjustment_ps: Bounds::new(-50, 100)?,
            }
        },
    })
}

#[test]
fn randomized_burst_reference() -> Result<()> {
    let mut random = Random(0x2700_2620_2680_021a);
    for trial in 0..1024_u64 {
        let path_count = 1 + random.next(4);
        let paths_len = usize::try_from(path_count).map_err(|_| Error::Overflow)?;
        let count = if trial == 0 { 128 } else { 1 + random.next(64) };
        let (fixtures, receipts) = generate(&mut random, paths_len, count)?;
        let ex = exchanges(&fixtures)?;
        let measurements = ordinary(&ex)?;
        let all = evidence(&measurements);
        let paths = all[..paths_len]
            .iter()
            .copied()
            .map(Path::new)
            .collect::<Vec<_>>();
        let mut order = (0..all.len()).collect::<Vec<_>>();
        // Fisher-Yates permutation: admission and result must not depend on
        // delivery order. The first trial exceeds the stock 31-sample cap.
        for i in (1..order.len()).rev() {
            let j =
                usize::try_from(random.next(u64::try_from(i + 1).map_err(|_| Error::Overflow)?))
                    .map_err(|_| Error::Overflow)?;
            order.swap(i, j);
        }
        let inputs = order.iter().map(|&i| all[i]).collect::<Vec<_>>();
        let points = order
            .iter()
            .map(|&i| Point {
                receipt: receipts[i],
                bounds: measurements[i].rtt_ps(),
            })
            .collect::<Vec<_>>();
        compare(
            &paths,
            &inputs,
            &receipts,
            &points,
            &random_policy(&mut random, path_count)?,
        )?;
    }
    Ok(())
}
