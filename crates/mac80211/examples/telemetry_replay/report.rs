// SPDX-License-Identifier: GPL-2.0-only
//! Report observed samples, explicit uncertainty and capture completeness.

use super::analysis::{AirSample, Distribution, Log, Radio, Report, StateKey, StatePoint};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};
use wireless_mac80211::telemetry::{Activity, Clock, Stamp};

fn elapsed(clock: Clock, start: u64, end: u64) -> Option<u64> {
    Stamp { clock, ticks: end }.elapsed_ns(Stamp {
        clock,
        ticks: start,
    })
}

fn percentile(sorted: &[u64], percent: usize) -> Option<u64> {
    let index = sorted
        .len()
        .checked_mul(percent)?
        .div_ceil(100)
        .checked_sub(1)?;
    sorted.get(index).copied()
}

fn distribution(out: &mut impl Write, label: &str, values: &mut [u64]) -> io::Result<()> {
    values.sort_unstable();
    writeln!(
        out,
        "{label} n={} p50_ns={:?} p95_ns={:?} p99_ns={:?} max_ns={:?}",
        values.len(),
        percentile(values, 50),
        percentile(values, 95),
        percentile(values, 99),
        values.last()
    )
}

fn latency(out: &mut impl Write, label: &str, values: &mut Distribution) -> io::Result<()> {
    distribution(out, &format!("{label} exact"), &mut values.exact)?;
    distribution(
        out,
        &format!("{label} interpolated"),
        &mut values.interpolated,
    )?;
    writeln!(
        out,
        "{label} max_sampling_uncertainty_ns={} unaligned={}",
        values.maximum_sampling_uncertainty_ns, values.unaligned
    )
}

fn rate(bytes: u128, span_ns: Option<u64>) -> Option<u128> {
    bytes
        .checked_mul(8_000_000_000)?
        .checked_div(u128::from(span_ns?))
}

fn aql(out: &mut impl Write, label: &str, samples: &mut [AirSample]) -> io::Result<()> {
    samples.sort_by_key(|s| s.ticks);
    let mut tx = 0_u128;
    let mut rx = 0_u128;
    let mut discontinuities = 0;
    for pair in samples.windows(2) {
        let (Some(dx), Some(dy)) = (
            pair[1].tx_us.checked_sub(pair[0].tx_us),
            pair[1].rx_us.checked_sub(pair[0].rx_us),
        ) else {
            discontinuities += 1;
            continue;
        };
        if pair[1].ticks == pair[0].ticks && (dx != 0 || dy != 0) {
            discontinuities += 1;
            continue;
        }
        tx += u128::from(dx);
        rx += u128::from(dy);
    }
    writeln!(
        out,
        "AQL {label} samples={} peak_pending_us={:?} observed_tx_delta_us={tx} observed_rx_delta_us={rx} discontinuities={discontinuities}",
        samples.len(),
        samples.iter().map(|s| s.pending_us).max()
    )
}

type ScanKey = (Radio, Clock);

fn scan_completions(states: &BTreeMap<StateKey, Vec<StatePoint>>) -> BTreeMap<ScanKey, Vec<u64>> {
    let mut scans = BTreeMap::<ScanKey, Vec<u64>>::new();
    for (key, points) in states {
        if key.activity == Activity::Scan {
            scans
                .entry((key.scope.into(), key.clock))
                .or_default()
                .extend(
                    points
                        .iter()
                        .filter(|p| p.state == 0 && p.detail == 0)
                        .map(|p| p.ticks),
                );
        }
    }
    for times in scans.values_mut() {
        times.sort_unstable();
    }
    scans
}

#[derive(Debug, Default)]
pub struct Dwell {
    pub intervals: BTreeMap<u32, Vec<u64>>,
    pub preceding_scan_ns: Vec<u64>,
    pub ambiguous: u64,
    pub transitions: u64,
}

pub fn dwell(key: StateKey, points: &mut [StatePoint], scans: &[u64]) -> Dwell {
    points.sort_by_key(|p| p.ticks);
    let mut result = Dwell::default();
    let mut previous: Option<StatePoint> = None;
    // Simultaneous inconsistent state observations cannot establish a
    // temporal boundary. Break the dwell interval rather than invent order.
    for batch in points.chunk_by(|a, b| a.ticks == b.ticks) {
        let Some(&point) = batch.first() else {
            continue;
        };
        if batch.iter().any(|p| p.state != point.state) {
            result.ambiguous += 1;
            previous = None;
            continue;
        }
        if let Some(prior) = previous {
            if prior.state == point.state {
                continue;
            }
            result.transitions += 1;
            if let Some(ns) = elapsed(key.clock, prior.ticks, point.ticks) {
                result.intervals.entry(prior.state).or_default().push(ns);
            } else {
                result.ambiguous += 1;
            }
            if key.activity == Activity::Residency
                && point.state == 0
                && let Some(index) = scans.partition_point(|&t| t <= point.ticks).checked_sub(1)
                && let Some(ns) = elapsed(key.clock, scans[index], point.ticks)
            {
                result.preceding_scan_ns.push(ns);
            }
        }
        previous = Some(point);
    }
    result
}

fn states(out: &mut impl Write, report: &mut Report) -> io::Result<()> {
    let scans = scan_completions(&report.states);
    for (&key, points) in &mut report.states {
        let preceding = scans
            .get(&(key.scope.into(), key.clock))
            .map_or(&[][..], Vec::as_slice);
        let mut dwell = dwell(key, points, preceding);
        writeln!(
            out,
            "STATE {key:?} observations={} transitions={} ambiguous={} detail_last={:?} (first/last intervals may be censored)",
            points.len(),
            dwell.transitions,
            dwell.ambiguous,
            points.last().map(|p| p.detail)
        )?;
        for (state, durations) in &mut dwell.intervals {
            distribution(
                out,
                &format!("STATE {key:?} value={state} dwell"),
                durations,
            )?;
        }
        if key.activity == Activity::Residency {
            distribution(
                out,
                &format!(
                    "STATE {key:?} preceding_successful_scan_completion_to_absence (not causation)"
                ),
                &mut dwell.preceding_scan_ns,
            )?;
        }
    }
    Ok(())
}

pub fn write(out: &mut impl Write, log: &Log, report: &mut Report) -> io::Result<()> {
    writeln!(
        out,
        "Records={} duplicate_exports={} owners={} missing_submit={} missing_terminal={} ambiguous_owners={} inconsistent_owners={} invalid_bytes={} rejected_clock_pairs={}",
        log.records.len(),
        log.duplicate,
        report.owner_count,
        report.missing_submit,
        report.missing_terminal,
        report.ambiguous_owners,
        report.inconsistent_owners,
        report.invalid_bytes,
        report.alignment_rejected
    )?;
    for (stream, loss) in log.loss().map_err(io::Error::other)? {
        writeln!(
            out,
            "STREAM {stream} observed={} missing_exports={} last={} recorder_overwritten={:?} retained_at_snapshot={:?} (None means suffix loss unknown)",
            loss.observed, loss.missing, loss.last, loss.overwritten, loss.retained
        )?;
    }
    write_latency(out, report)?;
    write_resources(out, report)?;
    states(out, report)
}

fn write_latency(out: &mut impl Write, report: &mut Report) -> io::Result<()> {
    for (key, values) in &mut report.latency {
        latency(out, &format!("SUBMIT_TO {key:?}"), values)?;
    }
    for (key, item) in &mut report.cadence {
        item.ticks.sort_unstable();
        let mut gaps = item
            .ticks
            .windows(2)
            .filter_map(|pair| elapsed(key.clock, pair[0], pair[1]))
            .collect::<Vec<_>>();
        let invalid = item
            .ticks
            .len()
            .saturating_sub(1)
            .saturating_sub(gaps.len());
        writeln!(
            out,
            "CADENCE {key:?} observations={} units={} invalid_gaps={invalid}",
            item.ticks.len(),
            item.units
        )?;
        distribution(out, &format!("CADENCE {key:?} gaps"), &mut gaps)?;
    }
    for ((scope, clock), link) in &report.links {
        let span = link
            .first
            .and_then(|first| elapsed(*clock, first, link.last));
        writeln!(
            out,
            "LINK {scope:?} clock={clock:?} observed_span_ns={span:?} confirmed_tx_bytes={} delivered_rx_bytes={} unknown_tx_bytes_owners={} acked={} failed={} fenced={} measured_packet_airtime_us={} observed_tx_bps={:?} observed_rx_bps={:?}",
            link.tx_bytes,
            link.rx_bytes,
            link.unknown_tx,
            link.acked,
            link.failed,
            link.fenced,
            link.airtime_us,
            rate(link.tx_bytes, span),
            rate(link.rx_bytes, span)
        )?;
    }
    Ok(())
}

fn write_resources(out: &mut impl Write, report: &mut Report) -> io::Result<()> {
    for (key, occupancy) in &report.occupancy {
        writeln!(out, "OCCUPANCY {key:?} {occupancy:?}")?;
    }
    for (key, samples) in &mut report.aql {
        aql(out, &format!("{key:?}"), samples)?;
    }
    for (key, count) in &report.irq {
        writeln!(out, "IRQ {key:?} count={count}")?;
    }
    for (key, polls) in &mut report.polls {
        writeln!(
            out,
            "NAPI {key:?} count={} work={} budget_exhausted={} over_budget={}",
            polls.count, polls.work, polls.budget_exhausted, polls.over_budget
        )?;
        distribution(
            out,
            &format!("NAPI {key:?} duration"),
            &mut polls.durations_ns,
        )?;
    }
    Ok(())
}
