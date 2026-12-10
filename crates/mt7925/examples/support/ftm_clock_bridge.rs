// SPDX-License-Identifier: GPL-2.0-only
//! Optional LPON clock capture replay. An RXD counter is not implicitly TSF.
//! The projection is a falsifiable identity hypothesis, never calibration.

use super::{Action, Event, Receipt, Result, check, read_source, require, stamp, word};
use std::{collections::BTreeMap, num::NonZeroU64, path::Path};
use wireless_mac80211::{
    clock_correlation::{
        Class, Counter, CrossTime, Domain, Estimator, Interval, Limits, Pair, Radio, Sample, Slot,
        Workspace,
    },
    telemetry::{Clock, Stamp},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Observation {
    before: u64,
    after: u64,
    tsf: u64,
    epoch: u64,
    phase: u32,
    ordinal: u32,
    tcr: u32,
    flags: u32,
}

impl Observation {
    fn parse(raw: &[u8; 48]) -> Result<Self> {
        let row = Self {
            before: stamp(raw, 0)?,
            after: stamp(raw, 8)?,
            tsf: stamp(raw, 16)?,
            epoch: stamp(raw, 24)?,
            phase: word(raw, 32)?,
            ordinal: word(raw, 36)?,
            tcr: word(raw, 40)?,
            flags: word(raw, 44)?,
        };
        require(
            row.before < row.after
                && row.phase <= 2
                && row.flags & !3 == 0
                && row.tcr != u32::MAX
                && (row.phase == 0 || row.epoch != 0 && row.ordinal != 0),
            "invalid LPON observation",
        )?;
        Ok(row)
    }
}

fn observations(raw: &[u8], count: u32, native: bool) -> Result<Vec<Observation>> {
    let (records, tail) = raw.as_chunks::<48>();
    require(
        tail.is_empty()
            && !records.is_empty()
            && usize::try_from(count).ok() == Some(records.len())
            && records.len() <= 8192,
        "clock observation extent",
    )?;
    let rows = records
        .iter()
        .map(Observation::parse)
        .collect::<Result<Vec<_>>>()?;
    require(
        rows.iter().all(|r| (r.flags & 1 != 0) == native)
            && rows.windows(2).all(|p| p[0].after <= p[1].before),
        "non-monotonic clock brackets or mixed capture mode",
    )?;
    Ok(rows)
}

fn verify_acks(rows: &[Observation], events: &[Event], acks: u32, native: bool) -> Result<()> {
    let mut phases = BTreeMap::<(u64, u32, u32), Vec<Observation>>::new();
    for &r in rows {
        if r.phase != 0 {
            phases
                .entry((r.epoch, r.ordinal, r.phase))
                .or_default()
                .push(r);
        }
    }
    let post_count = rows.iter().filter(|r| r.phase == 2).count();
    if native {
        require(
            !events.is_empty() && post_count == events.len(),
            "clock/native ACK count mismatch",
        )?;
        for e in events {
            let ordinal = u32::try_from(e.serial.saturating_sub(1).max(1))
                .map_err(|_| "native ACK ordinal")?;
            let pre = phases
                .get(&(e.device, ordinal, 1))
                .ok_or("missing pre-ACK clock")?;
            let post = phases
                .get(&(e.device, ordinal, 2))
                .ok_or("missing post-ACK clock")?;
            require(
                pre.len() == 1
                    && post.len() == 1
                    && pre[0].after <= e.before
                    && e.verified <= post[0].before,
                "clock bracket not bound to exact verified ACK",
            )?;
        }
    } else {
        require(
            usize::try_from(acks).ok() == Some(post_count),
            "clock/control ACK count mismatch",
        )?;
        let mut previous = 0;
        let mut epoch = None;
        for r in rows.iter().filter(|r| r.phase == 2) {
            require(
                previous + 1 == r.ordinal && epoch.is_none_or(|v| v == r.epoch),
                "non-consecutive control ACK clock events",
            )?;
            let pre = phases
                .get(&(r.epoch, r.ordinal, 1))
                .ok_or("missing control pre-ACK clock")?;
            require(
                pre.iter().any(|p| p.after <= r.before),
                "control ACK bracket order",
            )?;
            previous = r.ordinal;
            epoch = Some(r.epoch);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Domains {
    pair: Pair,
    source: Clock,
    target: Clock,
}

impl Domains {
    fn new(incarnation: NonZeroU64) -> Result<Self> {
        // IDs are local to this one capture replay; never exported as a
        // reusable hardware clock certificate or shared between captures.
        let source = Clock {
            domain: NonZeroU64::MIN,
            hz: NonZeroU64::new(1_000_000).ok_or("TSF rate")?,
        };
        let target = Clock {
            domain: NonZeroU64::new(2).ok_or("host domain")?,
            hz: NonZeroU64::new(1_000_000_000).ok_or("host rate")?,
        };
        let radio = Radio {
            device: incarnation,
            radio: NonZeroU64::MIN,
        };
        let pair = check(Pair::new(
            Domain {
                clock: source,
                class: Class::Tsf { radio, link: None },
            },
            Domain {
                clock: target,
                class: Class::HostMonotonic(incarnation),
            },
        ))?;
        Ok(Self {
            pair,
            source,
            target,
        })
    }

    const fn tsf(self, ticks: u64) -> Stamp {
        Stamp {
            clock: self.source,
            ticks,
        }
    }

    const fn host(self, ticks: u64) -> Stamp {
        Stamp {
            clock: self.target,
            ticks,
        }
    }
}

// Use bounded local windows: retain all samples, no fitted outliers, no
// extrapolation across an unobserved span, and explicit rate sensitivity.
const WINDOW: usize = 32;
const LIMITS: Limits = Limits {
    drift_ppb: 1_000_000,
    wander_ppb: 0,
    outliers: 0,
    min_span_ns: 100_000,
    extrapolation_ns: 0,
};

fn hypothetical_projection(
    domains: Domains,
    rows: &[Observation],
    anchor: Observation,
    rxd: u32,
    callback: u64,
) -> wireless_mac80211::clock_correlation::Result<Interval> {
    use wireless_mac80211::clock_correlation::Error;
    let first = rows.first().ok_or(Error::InsufficientEvidence)?;
    let last = rows.last().ok_or(Error::InsufficientEvidence)?;
    // Explicitly forbid extrapolation across an exchange/route epoch.
    if rows.len() > WINDOW
        || rows
            .iter()
            .any(|r| r.epoch != anchor.epoch || r.flags != anchor.flags)
        || callback.abs_diff(anchor.before) >= (1_u64 << 31) * 1000
        || last.after.saturating_sub(first.before) >= (1_u64 << 31) * 1000
    {
        return Err(Error::OutsideValidity);
    }
    let mut estimator = Estimator::new(
        domains.pair,
        domains.tsf(first.tsf),
        domains.host(first.before),
        LIMITS,
        [Slot::EMPTY; WINDOW],
    )?;
    for r in rows {
        estimator.push(Sample::bracket(
            domains.tsf(r.tsf),
            domains.host(r.before),
            domains.host(r.after),
            0,
            1000, // TSF tick quantization, in addition to the complete host bracket
        )?)?;
    }
    let needed = Estimator::<[Slot; WINDOW]>::required_workspace(WINDOW)?;
    let mut workspace = vec![Workspace::EMPTY; needed];
    let mapping = estimator.fit(&mut workspace)?;
    // This extension deliberately asks *what if* the RXD is the low 32
    // bits of this TSF. Neither Counter nor Mapping establishes that fact.
    let counter = Counter::new(domains.tsf(anchor.tsf), 32)?;
    let hypothesized = counter.near(u64::from(rxd))?;
    mapping
        .project(CrossTime::point(hypothesized))?
        .relative_to(domains.host(callback))
}

fn project_action(domains: Domains, rows: &[Observation], action: Action) {
    let Some(rxd) = action.rxd_timestamp else {
        println!("clock_hypothesis\t{}\tmissing-rxd", action.vector);
        return;
    };
    let i = rows.partition_point(|r| r.after <= action.stamp);
    let Some((index, nearest)) = [i.checked_sub(1), (i < rows.len()).then_some(i)]
        .into_iter()
        .flatten()
        .map(|j| (j, rows[j]))
        .min_by_key(|(_, r)| r.before.abs_diff(action.stamp))
    else {
        println!("clock_hypothesis\t{}\tmissing-anchor", action.vector);
        return;
    };
    let start = index.saturating_sub(WINDOW / 2);
    let end = (start + WINDOW).min(rows.len());
    // Keep only the contiguous same-epoch run around the nearest anchor.
    let lo = rows[start..index]
        .iter()
        .rposition(|r| r.epoch != nearest.epoch || r.flags != nearest.flags)
        .map_or(start, |p| start + p + 1);
    let hi = rows[index + 1..end]
        .iter()
        .position(|r| r.epoch != nearest.epoch || r.flags != nearest.flags)
        .map_or(end, |p| index + 1 + p);
    match hypothetical_projection(domains, &rows[lo..hi], nearest, rxd, action.stamp) {
        Ok(interval) => println!(
            "clock_hypothesis\t{}\t{}\t{}\t{}\t{}",
            action.vector,
            rxd,
            interval.lower(),
            interval.upper(),
            if interval.lower() > 0 {
                "inconsistent-after-callback"
            } else {
                "not-falsified"
            }
        ),
        Err(error) => println!("clock_hypothesis\t{}\t{}\t{error:?}", action.vector, rxd),
    }
}

pub(super) fn analyze(
    path: &Path,
    actions: &[Action],
    receipts: &[Receipt],
    events: &[Event],
    acks: u32,
) -> Result<()> {
    if !path.join("clock-bridge.bin").exists() && !path.join("clock-status.bin").exists() {
        return Ok(());
    }
    let status = read_source(path, "clock-status.bin")?;
    require(
        status.len() == 12 && word(&status, 0)? == 0,
        "clock capture error",
    )?;
    let omac = word(&status, 4)?;
    require(omac <= 3, "invalid clock OMAC")?;
    let count = word(&status, 8)?;
    let native = !receipts.is_empty();
    let rows = observations(&read_source(path, "clock-bridge.bin")?, count, native)?;
    verify_acks(&rows, events, acks, native)?;
    let incarnation = NonZeroU64::new(rows[0].before).ok_or("zero capture incarnation")?;
    let domains = Domains::new(incarnation)?;
    println!("clock_summary\t{omac}\t{count}\t{native}");
    for r in &rows {
        println!(
            "clock_observation\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            r.before, r.after, r.tsf, r.epoch, r.phase, r.ordinal, r.tcr, r.flags
        );
    }
    // A readable register is not necessarily a running clock. Preserve
    // the successful ACK inventory even when no clock mapping is possible.
    if rows.iter().all(|r| r.tsf == rows[0].tsf) {
        println!("clock_progress\tstalled");
    } else {
        for action in actions {
            project_action(domains, &rows, *action);
        }
    }
    // Success validates the captured observation/ACK inventory, not the
    // unestablished RXD clock identity or physical ranging calibration.
    println!("clock_inventory_validated");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(ticks: u64, before: u64) -> Observation {
        Observation {
            before,
            after: before + 800,
            tsf: ticks,
            epoch: 7,
            phase: 0,
            ordinal: 0,
            tcr: 0,
            flags: 1,
        }
    }

    #[test]
    fn exact_brackets_project_low_word_wrap_without_claiming_identity() -> Result<()> {
        let d = Domains::new(NonZeroU64::MIN)?;
        let base = u64::from(u32::MAX) - 100;
        let host = 1_000_000_000;
        let samples = [
            row(base, host),
            row(base + 100, host + 100_000),
            row(base + 200, host + 200_000),
            row(base + 300, host + 300_000),
        ];
        let event = base + 150;
        let raw = u32::try_from(event & u64::from(u32::MAX)).map_err(|_| "low word")?;
        let result = check(hypothetical_projection(
            d,
            &samples,
            samples[2],
            raw,
            host + 160_000,
        ))?;
        assert!(result.contains(-10_000));
        assert!(result.upper() < 0);
        // Same raw tick, earlier software callback: hypothesis falsified.
        let inconsistent = check(hypothetical_projection(
            d,
            &samples,
            samples[1],
            raw,
            host + 145_000,
        ))?;
        assert!(inconsistent.lower() > 0);
        Ok(())
    }

    #[test]
    fn discontinuity_and_foreign_epoch_are_not_smoothed_away() -> Result<()> {
        let d = Domains::new(NonZeroU64::MIN)?;
        let mut samples = [
            row(100, 1_000_000),
            row(200, 1_100_000),
            row(250, 1_200_000),
            row(350, 1_300_000),
        ];
        assert!(hypothetical_projection(d, &samples, samples[1], 200, 1_100_500).is_err());
        samples[2] = row(300, 1_200_000);
        samples[3] = row(400, 1_300_000);
        samples[3].epoch = 8;
        assert!(hypothetical_projection(d, &samples, samples[1], 200, 1_100_500).is_err());
        Ok(())
    }

    #[test]
    fn native_ack_clock_observations_require_exact_epoch_and_order() -> Result<()> {
        let mut pre = row(100, 1_000_000);
        pre.phase = 1;
        pre.ordinal = 1;
        let mut post = row(101, 1_002_000);
        post.phase = 2;
        post.ordinal = 1;
        let event = Event {
            device: 7,
            serial: 1,
            before: 1_000_900,
            verified: 1_001_900,
        };
        verify_acks(&[pre, post], &[event], 0, true)?;
        post.epoch = 8;
        assert!(verify_acks(&[pre, post], &[event], 0, true).is_err());
        post.epoch = 7;
        post.before = 1_001_000;
        assert!(verify_acks(&[pre, post], &[event], 0, true).is_err());
        Ok(())
    }
}
