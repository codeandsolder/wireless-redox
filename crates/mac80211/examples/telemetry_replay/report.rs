// SPDX-License-Identifier: GPL-2.0-only
//! Report observed samples, explicit uncertainty and capture completeness.

use super::analysis::{
    AirSample, Distribution, Link, Log, Payload, Radio, Report, StateKey, StatePoint,
};
use std::{
    collections::BTreeMap,
    io::{self, Write},
};
use wireless_mac80211::telemetry::{Activity, Clock, Scope, Stamp};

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

#[derive(Clone, Copy, Debug)]
pub struct Window {
    start: u64,
    width: u64,
    pub ns: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WindowBytes {
    pub tx: u128,
    pub rx: u128,
    pub unknown_tx: u64,
}

impl Window {
    pub fn from_points(key: StateKey, points: &[StatePoint]) -> Option<Self> {
        if key.id == 0 || key.scope.peer.is_some() || key.activity != Activity::Measurement {
            return None;
        }
        let [first, second] = points else {
            return None;
        };
        let (start, end) = match (first.state, second.state) {
            (1, 0) => (first.ticks, second.ticks),
            (0, 1) => (second.ticks, first.ticks),
            _ => return None,
        };
        let ns = elapsed(key.clock, start, end)?;
        if ns == 0 {
            return None;
        }
        Some(Self {
            start,
            width: end.wrapping_sub(start),
            ns,
        })
    }

    pub fn bytes(self, link: &Link) -> WindowBytes {
        let mut result = WindowBytes::default();
        for item in &link.payloads {
            if item.ticks.wrapping_sub(self.start) >= self.width {
                continue;
            }
            match item.payload {
                Payload::Tx(Some(bytes)) => result.tx += u128::from(bytes),
                Payload::Tx(None) => result.unknown_tx += 1,
                Payload::Rx(bytes) => result.rx += u128::from(bytes),
            }
        }
        result
    }
}

fn includes(window: Scope, link: Scope) -> bool {
    window.device == link.device
        && window.radio == link.radio
        && window.interface.is_none_or(|id| link.interface == Some(id))
        && window.link.is_none_or(|id| link.link == Some(id))
}

fn windows(out: &mut impl Write, report: &Report, coverage: &str) -> io::Result<()> {
    for (&key, points) in &report.states {
        if key.activity != Activity::Measurement {
            continue;
        }
        let Some(window) = Window::from_points(key, points) else {
            writeln!(out, "WINDOW {key:?} invalid_or_incomplete")?;
            continue;
        };
        writeln!(
            out,
            "WINDOW {key:?} span_ns={} coverage={coverage}",
            window.ns
        )?;
        for (&(scope, clock), link) in &report.links {
            if clock != key.clock || !includes(key.scope, scope) {
                continue;
            }
            let bytes = window.bytes(link);
            writeln!(
                out,
                "WINDOW_LINK id={} {scope:?} confirmed_tx_bytes={} delivered_rx_bytes={} unknown_tx_owners={} recorded_tx_bps={:?} recorded_rx_bps={:?}",
                key.id,
                bytes.tx,
                bytes.rx,
                bytes.unknown_tx,
                rate(bytes.tx, Some(window.ns)),
                rate(bytes.rx, Some(window.ns))
            )?;
        }
    }
    Ok(())
}

fn states(out: &mut impl Write, report: &mut Report) -> io::Result<()> {
    let scans = scan_completions(&report.states);
    for (&key, points) in &mut report.states {
        if key.activity == Activity::Measurement {
            continue;
        }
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
    let losses = log.loss();
    let coverage = if losses
        .values()
        .any(|loss| loss.missing != 0 || loss.overwritten.is_some_and(|n| n != 0))
    {
        "partial"
    } else if losses.is_empty() || losses.values().any(|loss| !loss.tail_accounted) {
        "unknown"
    } else {
        "export_accounted"
    };
    for (stream, loss) in losses {
        writeln!(
            out,
            "STREAM {stream} observed={} missing_exports={} last={} recorder_overwritten={:?} retained_at_snapshot={:?} snapshot_through={:?} tail_accounted={}",
            loss.observed,
            loss.missing,
            loss.last,
            loss.overwritten,
            loss.retained,
            loss.snapshot_through,
            loss.tail_accounted
        )?;
    }
    write_latency(out, report)?;
    write_resources(out, report)?;
    windows(out, report, coverage)?;
    states(out, report)
}

fn write_latency(out: &mut impl Write, report: &mut Report) -> io::Result<()> {
    for (key, values) in &mut report.latency {
        latency(out, &format!("SUBMIT_TO {key:?}"), values)?;
    }
    for (key, gap) in &mut report.stage_gaps {
        latency(
            out,
            &format!("LAST_STAGE_TO_LAST_STAGE {key:?} forward"),
            &mut gap.forward,
        )?;
        latency(
            out,
            &format!("LAST_STAGE_TO_LAST_STAGE {key:?} reversed"),
            &mut gap.reversed,
        )?;
        writeln!(
            out,
            "LAST_STAGE_TO_LAST_STAGE {key:?} missing={} ambiguous={}",
            gap.missing, gap.ambiguous
        )?;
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
        writeln!(
            out,
            "OCCUPANCY {key:?} {occupancy:?} mean_sampled_used={:?}",
            occupancy
                .sum_used
                .checked_div(u128::from(occupancy.samples))
        )?;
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
