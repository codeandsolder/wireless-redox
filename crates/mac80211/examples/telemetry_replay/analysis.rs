// SPDX-License-Identifier: GPL-2.0-only
//! Offline aggregation. No inferred packet identities or completion stages.

use super::alignment::{Alignment, Duration};
use std::{
    collections::{BTreeMap, btree_map::Entry},
    num::NonZeroU64,
};
use wireless_mac80211::telemetry::{
    Activity, Clock, Event, Outcome, Owner, Queue, Record, Scope, Stage, Stamp, Stats, Unit,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Radio {
    pub device: NonZeroU64,
    pub radio: NonZeroU64,
}

impl From<Scope> for Radio {
    fn from(scope: Scope) -> Self {
        Self {
            device: scope.device,
            radio: scope.radio,
        }
    }
}

#[derive(Debug, Default)]
pub struct Log {
    pub records: BTreeMap<(NonZeroU64, NonZeroU64), Record>,
    pub snapshots: BTreeMap<NonZeroU64, Stats>,
    pub duplicate: u64,
    clocks: BTreeMap<NonZeroU64, NonZeroU64>,
}

impl Log {
    pub fn insert(&mut self, record: Record) -> Result<(), &'static str> {
        self.register_clock(record.sample.at.clock)?;
        if let Event::Correlation { other, .. } = record.sample.event {
            self.register_clock(other.clock)?;
        }
        match self.records.entry((record.stream, record.sequence)) {
            Entry::Vacant(slot) => {
                slot.insert(record);
            }
            Entry::Occupied(slot) if slot.get() == &record => {
                self.duplicate += 1;
            }
            Entry::Occupied(_) => {
                return Err("conflicting record with identical stream and sequence");
            }
        }
        Ok(())
    }

    fn register_clock(&mut self, clock: Clock) -> Result<(), &'static str> {
        match self.clocks.entry(clock.domain) {
            Entry::Vacant(slot) => {
                slot.insert(clock.hz);
            }
            Entry::Occupied(slot) if slot.get() == &clock.hz => {}
            Entry::Occupied(_) => return Err("clock domain reused at different rate"),
        }
        Ok(())
    }

    pub fn snapshot(&mut self, stream: NonZeroU64, stats: Stats) -> Result<(), &'static str> {
        let retained = u64::try_from(stats.retained).map_err(|_| "invalid retained count")?;
        if stats
            .overwritten
            .checked_add(stats.drained)
            .and_then(|n| n.checked_add(retained))
            != Some(stats.recorded)
        {
            return Err("inconsistent recorder snapshot");
        }
        if self.snapshots.get(&stream).is_some_and(|prior| {
            stats.recorded < prior.recorded
                || stats.drained < prior.drained
                || stats.overwritten < prior.overwritten
        }) {
            return Err("regressed recorder snapshot");
        }
        self.snapshots.insert(stream, stats);
        Ok(())
    }

    pub fn loss(&self) -> Result<BTreeMap<NonZeroU64, Loss>, &'static str> {
        let mut streams = BTreeMap::<NonZeroU64, Loss>::new();
        for &(stream, sequence) in self.records.keys() {
            let loss = streams.entry(stream).or_default();
            loss.missing += sequence.get() - loss.last - 1;
            loss.last = sequence.get();
            loss.observed += 1;
        }
        for (&stream, snapshot) in &self.snapshots {
            let loss = streams.entry(stream).or_default();
            if snapshot.recorded < loss.last {
                return Err("snapshot predates exported records");
            }
            loss.missing += snapshot.recorded - loss.last;
            loss.last = snapshot.recorded;
            loss.overwritten = Some(snapshot.overwritten);
            loss.retained = Some(snapshot.retained);
        }
        Ok(streams)
    }
}

#[derive(Debug, Default)]
pub struct Loss {
    pub observed: u64,
    pub last: u64,
    pub missing: u64,
    pub overwritten: Option<u64>,
    pub retained: Option<usize>,
}

#[derive(Clone, Copy, Debug)]
struct Submitted {
    at: Stamp,
    scope: Scope,
    bytes: u32,
    descriptors: Option<u32>,
}

#[derive(Clone, Copy, Debug)]
struct Terminal {
    at: Stamp,
    scope: Scope,
    outcome: Outcome,
    acked_bytes: Option<u32>,
    airtime_us: Option<u32>,
}

#[derive(Clone, Copy, Debug)]
struct Completion {
    at: Stamp,
    scope: Scope,
    stage: Stage,
    count: u32,
}

#[derive(Debug, Default)]
struct Trace {
    submit: Option<Submitted>,
    terminal: Option<Terminal>,
    completions: Vec<Completion>,
    ambiguous: bool,
}

#[derive(Debug, Default)]
pub struct Distribution {
    pub exact: Vec<u64>,
    pub interpolated: Vec<u64>,
    pub maximum_sampling_uncertainty_ns: u64,
    pub unaligned: u64,
}

impl Distribution {
    fn add(&mut self, duration: Option<Duration>) {
        match duration {
            Some(Duration::Exact(ns)) => self.exact.push(ns),
            Some(Duration::Interpolated {
                ns,
                sampling_uncertainty_ns,
            }) => {
                self.interpolated.push(ns);
                self.maximum_sampling_uncertainty_ns = self
                    .maximum_sampling_uncertainty_ns
                    .max(sampling_uncertainty_ns);
            }
            None => self.unaligned += 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StageKey {
    pub radio: Radio,
    pub clock: Clock,
    pub stage: Stage,
    pub unit: Option<Unit>,
}

#[derive(Debug, Default)]
pub struct Cadence {
    pub ticks: Vec<u64>,
    pub units: u128,
}

#[derive(Debug, Default)]
pub struct Link {
    pub first: Option<u64>,
    pub last: u64,
    pub tx_bytes: u128,
    pub rx_bytes: u128,
    pub unknown_tx: u64,
    pub acked: u64,
    pub failed: u64,
    pub fenced: u64,
    pub airtime_us: u128,
}

impl Link {
    fn observe(&mut self, ticks: u64) {
        self.first = Some(self.first.map_or(ticks, |first| first.min(ticks)));
        self.last = self.last.max(ticks);
    }
}

#[derive(Debug, Default)]
pub struct Occupancy {
    pub samples: u64,
    pub peak: u32,
    pub capacity: Option<u32>,
    pub full: u64,
    pub inconsistent: u64,
}

#[derive(Debug, Default)]
pub struct Polls {
    pub count: u64,
    pub work: u128,
    pub budget_exhausted: u64,
    pub over_budget: u64,
    pub durations_ns: Vec<u64>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StateKey {
    pub scope: Scope,
    pub clock: Clock,
    pub activity: Activity,
    pub id: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct StatePoint {
    pub ticks: u64,
    pub state: u32,
    pub detail: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct AirSample {
    pub ticks: u64,
    pub pending_us: u64,
    pub tx_us: u64,
    pub rx_us: u64,
}

#[derive(Debug, Default)]
pub struct Report {
    pub missing_submit: u64,
    pub missing_terminal: u64,
    pub ambiguous_owners: u64,
    pub inconsistent_owners: u64,
    pub owner_count: usize,
    pub invalid_bytes: u64,
    pub alignment_rejected: usize,
    pub latency: BTreeMap<(Unit, Stage), Distribution>,
    pub cadence: BTreeMap<StageKey, Cadence>,
    pub links: BTreeMap<(Scope, Clock), Link>,
    pub occupancy: BTreeMap<(Scope, Queue, u32), Occupancy>,
    pub aql: BTreeMap<(Scope, Clock, usize), Vec<AirSample>>,
    pub irq: BTreeMap<(Radio, u32), u64>,
    pub polls: BTreeMap<(Radio, u32), Polls>,
    pub states: BTreeMap<StateKey, Vec<StatePoint>>,
}

impl Report {
    fn link(&mut self, scope: Scope, at: Stamp) -> &mut Link {
        let link = self.links.entry((scope.per_link(), at.clock)).or_default();
        link.observe(at.ticks);
        link
    }

    fn cadence(&mut self, scope: Scope, at: Stamp, stage: Stage, count: u32, unit: Option<Unit>) {
        let item = self
            .cadence
            .entry(StageKey {
                radio: scope.into(),
                clock: at.clock,
                stage,
                unit,
            })
            .or_default();
        item.ticks.push(at.ticks);
        item.units += u128::from(count);
    }

    fn occupancy(&mut self, scope: Scope, queue: Queue, id: u32, used: u32, capacity: Option<u32>) {
        let entry = self.occupancy.entry((scope, queue, id)).or_default();
        entry.samples += 1;
        entry.peak = entry.peak.max(used);
        if let Some(cap) = capacity {
            entry.capacity = Some(entry.capacity.map_or(cap, |prior| prior.max(cap)));
            entry.full += u64::from(used == cap);
            entry.inconsistent += u64::from(used > cap);
        }
    }

    fn observe_other(&mut self, record: &Record) {
        let wireless_mac80211::telemetry::Sample { at, scope, event } = record.sample;
        match event {
            Event::RxDelivered { bytes } => self.link(scope, at).rx_bytes += u128::from(bytes),
            Event::CompletionBatch { stage, count, .. } => {
                self.cadence(scope, at, stage, count, None);
            }
            Event::Irq { vector, .. } => *self.irq.entry((scope.into(), vector)).or_default() += 1,
            Event::Poll {
                queue,
                work,
                budget,
                duration_ns,
            } => {
                let poll = self.polls.entry((scope.into(), queue)).or_default();
                poll.count += 1;
                poll.work += u128::from(work);
                poll.budget_exhausted += u64::from(budget != 0 && work >= budget);
                poll.over_budget += u64::from(budget != 0 && work > budget);
                if let Some(duration) = duration_ns {
                    poll.durations_ns.push(duration);
                }
            }
            Event::Occupancy {
                queue,
                id,
                used,
                capacity,
            } => self.occupancy(scope, queue, id, used, capacity),
            Event::Airtime {
                ac,
                pending_us,
                tx_us,
                rx_us,
            } => self
                .aql
                .entry((scope, at.clock, ac.index()))
                .or_default()
                .push(AirSample {
                    ticks: at.ticks,
                    pending_us,
                    tx_us,
                    rx_us,
                }),
            Event::State {
                activity,
                id,
                state,
                detail,
            } => self
                .states
                .entry(StateKey {
                    scope,
                    clock: at.clock,
                    activity,
                    id,
                })
                .or_default()
                .push(StatePoint {
                    ticks: at.ticks,
                    state,
                    detail,
                }),
            _ => {}
        }
    }

    fn observe(&mut self, traces: &mut BTreeMap<(Radio, Owner), Trace>, record: &Record) {
        let wireless_mac80211::telemetry::Sample { at, scope, event } = record.sample;
        if scope.link.is_some() {
            self.link(scope, at);
        }
        let radio = scope.into();
        match event {
            Event::Submit {
                owner,
                bytes,
                descriptors,
            } => {
                let trace = traces.entry((radio, owner)).or_default();
                trace.ambiguous |= trace
                    .submit
                    .replace(Submitted {
                        at,
                        scope,
                        bytes,
                        descriptors,
                    })
                    .is_some();
            }
            Event::Terminal {
                owner,
                outcome,
                acked_bytes,
                airtime_us,
            } => {
                let trace = traces.entry((radio, owner)).or_default();
                trace.ambiguous |= trace
                    .terminal
                    .replace(Terminal {
                        at,
                        scope,
                        outcome,
                        acked_bytes,
                        airtime_us,
                    })
                    .is_some();
                self.cadence(scope, at, Stage::Terminal, 1, Some(owner.unit));
            }
            Event::DmaComplete { owner, count } | Event::TokenFree { owner, count } => {
                let stage = if matches!(event, Event::DmaComplete { .. }) {
                    Stage::Dma
                } else {
                    Stage::Token
                };
                traces
                    .entry((radio, owner))
                    .or_default()
                    .completions
                    .push(Completion {
                        at,
                        scope,
                        stage,
                        count,
                    });
                self.cadence(scope, at, stage, count, Some(owner.unit));
            }
            _ => self.observe_other(record),
        }
    }

    fn terminal(&mut self, unit: Unit, submit: Option<Submitted>, terminal: Terminal) {
        if unit != Unit::Packet {
            return;
        }
        let invalid = terminal.acked_bytes.is_some_and(|bytes| {
            submit.is_some_and(|s| bytes > s.bytes)
                || (bytes != 0 && matches!(terminal.outcome, Outcome::Failed | Outcome::Unknown))
        });
        if invalid {
            self.invalid_bytes += 1;
        }
        let link = self.link(terminal.scope, terminal.at);
        match terminal.outcome {
            Outcome::Acked => link.acked += 1,
            Outcome::Failed => link.failed += 1,
            Outcome::Fenced => link.fenced += 1,
            Outcome::Unknown => {}
        }
        if let Some(bytes) = terminal.acked_bytes.filter(|_| !invalid) {
            link.tx_bytes += u128::from(bytes);
        } else {
            link.unknown_tx += 1;
        }
        if let Some(airtime) = terminal.airtime_us {
            link.airtime_us += u128::from(airtime);
        }
    }

    fn trace(&mut self, owner: Owner, trace: Trace, alignment: &Alignment) {
        self.missing_submit += u64::from(trace.submit.is_none());
        self.missing_terminal += u64::from(trace.terminal.is_none());
        if trace.ambiguous {
            self.ambiguous_owners += 1;
            return;
        }
        let Some(submit) = trace.submit else {
            if let Some(terminal) = trace.terminal {
                self.terminal(owner.unit, None, terminal);
            }
            return;
        };
        let matching = |scope: Scope| {
            let a = submit.scope;
            !(a.interface
                .zip(scope.interface)
                .is_some_and(|(x, y)| x != y)
                || a.peer.zip(scope.peer).is_some_and(|(x, y)| x != y))
        };
        let dma_count: u64 = trace
            .completions
            .iter()
            .filter(|c| c.stage == Stage::Dma)
            .map(|c| u64::from(c.count))
            .sum();
        if trace.terminal.is_some_and(|t| !matching(t.scope))
            || trace.completions.iter().any(|c| !matching(c.scope))
            || submit
                .descriptors
                .is_some_and(|count| dma_count > u64::from(count))
        {
            self.inconsistent_owners += 1;
            return;
        }
        for completion in trace.completions {
            self.latency
                .entry((owner.unit, completion.stage))
                .or_default()
                .add(alignment.elapsed(submit.at, completion.at));
        }
        if let Some(terminal) = trace.terminal {
            self.latency
                .entry((owner.unit, Stage::Terminal))
                .or_default()
                .add(alignment.elapsed(submit.at, terminal.at));
            self.terminal(owner.unit, Some(submit), terminal);
        }
    }
}

pub fn analyze(log: &Log) -> Report {
    let mut alignment = Alignment::default();
    for record in log.records.values() {
        if let Event::Correlation {
            other,
            uncertainty_ns,
        } = record.sample.event
        {
            alignment.observe(record.sample.at, other, uncertainty_ns);
        }
    }
    alignment.finish();
    let mut report = Report {
        alignment_rejected: alignment.rejected(),
        ..Report::default()
    };
    let mut traces = BTreeMap::new();
    for record in log.records.values() {
        report.observe(&mut traces, record);
    }
    report.owner_count = traces.len();
    for ((_, owner), trace) in traces {
        report.trace(owner, trace, &alignment);
    }
    report
}
