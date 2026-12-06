// SPDX-License-Identifier: GPL-2.0-only
//! Matched synthetic link-policy replay with logical FIFO delivery.
//!
//! Default: built-in time-varying service trace. With `--trace`, read
//! whitespace-separated phase rows from stdin: `start_us service0_us
//! service1_us resident_mask` (decimal, bit 0/1). First phase starts at
//! zero; final phase must permit both links so every baseline can drain.
//! All four runs use identical offered traffic and exogenous service
//! phases. Each original published owner completes on its original link.
//! This is an explicit performance model, not an RF measurement or a
//! counterfactual inference from an unrelated real capture.

use std::{
    collections::VecDeque,
    fmt::Debug,
    io::{self, BufRead},
    num::{NonZeroU32, NonZeroU64},
};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    link_policy::{
        self, Activity, Admission, Conflict, Current, Decision, Fallback, Head, Link, Metrics,
        Observation, Policy, Snapshot, Weights,
    },
    link_reconfiguration::{Id, Mld},
    mlme::topology::{Address, LINK_COUNT},
    telemetry::{Clock, Scope, Stamp},
    tid_link::{self, Direction},
    tx_scheduler::{Ac, Priority},
};

const COUNT: usize = 2000;
const ARRIVAL_US: u64 = 50;
const BYTES: u32 = 1500;
const HORIZON: u64 = COUNT as u64 * ARRIVAL_US;
const BITS_US: u64 = BYTES as u64 * 8_000_000;
const REORDER_WINDOW: usize = 64;
const SAMPLE_COUNT: usize = 16;

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

fn check<T, E: Debug>(result: Result<T, E>) -> io::Result<T> {
    result.map_err(|error| io::Error::other(format!("{error:?}")))
}

fn nz(n: u64) -> io::Result<NonZeroU64> {
    NonZeroU64::new(n).ok_or_else(|| invalid("zero identity/rate"))
}

const fn stamp(clock: Clock, ticks: u64) -> Stamp {
    Stamp { clock, ticks }
}

#[derive(Clone, Copy, Debug)]
struct Phase {
    at: u64,
    service: [u32; 2],
    resident: u16,
}

const DEFAULT_TRACE: [Phase; 5] = [
    Phase {
        at: 0,
        service: [100, 50],
        resident: 3,
    },
    Phase {
        at: 25_000,
        service: [100, 160],
        resident: 3,
    },
    Phase {
        at: 50_000,
        service: [95, 45],
        resident: 3,
    },
    Phase {
        at: 75_000,
        service: [100, 50],
        resident: 1,
    },
    Phase {
        at: 82_000,
        service: [100, 50],
        resident: 3,
    },
];

fn read_trace(input: impl BufRead) -> io::Result<Vec<Phase>> {
    let mut phases = Vec::new();
    for line in input.lines() {
        let line = line?;
        let line = line.split('#').next().unwrap_or_default();
        let fields = line.split_whitespace().collect::<Vec<_>>();
        let row: [&str; 4] = match fields.as_slice() {
            [] => continue,
            [at, a, b, mask] => [at, a, b, mask],
            _ => return Err(invalid("expected four phase fields")),
        };
        let phase = Phase {
            at: check(row[0].parse())?,
            service: [check(row[1].parse())?, check(row[2].parse())?],
            resident: check(row[3].parse())?,
        };
        if phase.resident & !3 != 0
            || phase.service.contains(&0)
            || phases
                .last()
                .is_some_and(|last: &Phase| last.at >= phase.at)
        {
            return Err(invalid("invalid phase geometry"));
        }
        phases.push(phase);
    }
    if phases.first().is_none_or(|phase| phase.at != 0)
        || phases.last().is_none_or(|phase| phase.resident != 3)
    {
        return Err(invalid(
            "trace must start at zero and end with both links usable",
        ));
    }
    Ok(phases)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mode {
    Single0,
    Single1,
    Str,
    Nstr,
}

#[derive(Clone, Copy, Debug)]
struct Packet {
    sequence: usize,
    arrived: u64,
}

#[derive(Clone, Copy, Debug)]
struct Flight {
    packet: Packet,
    start: u64,
    end: u64,
}

#[derive(Clone, Copy, Debug)]
struct Completed {
    start: u64,
    end: u64,
    latency: u64,
}

#[derive(Debug, Default)]
struct Radio {
    flight: Option<Flight>,
    recent: VecDeque<Completed>,
    sent: usize,
}

impl Radio {
    fn complete(&mut self, now: u64) -> Option<Packet> {
        let flight = self.flight.filter(|flight| flight.end == now)?;
        self.flight = None;
        if self.recent.len() == SAMPLE_COUNT {
            self.recent.pop_front();
        }
        self.recent.push_back(Completed {
            start: flight.start,
            end: now,
            latency: now - flight.packet.arrived,
        });
        Some(flight.packet)
    }

    fn observe(&self, link: &Link, clock: Clock) -> Option<Observation> {
        let first = self.recent.front()?;
        let last = self.recent.back()?;
        // Only actual completed service spans contribute the modeled rate.
        // Idle gaps are not incorrectly treated as zero PHY capacity.
        let air: u64 = self
            .recent
            .iter()
            .map(|sample| sample.end - sample.start)
            .sum();
        let mut latency = self
            .recent
            .iter()
            .map(|sample| sample.latency)
            .collect::<Vec<_>>();
        latency.sort_unstable();
        let tail = (latency.len() >= SAMPLE_COUNT).then(|| percentile99(&latency));
        Some(Observation {
            scope: Scope {
                device: link.id.mld.device,
                radio: link.radio,
                interface: Some(link.id.mld.interface),
                link: Some(link.id.lifetime),
                peer: Some(link.id.mld.peer),
            },
            ac: Ac::BestEffort,
            start: stamp(clock, first.start),
            end: stamp(clock, last.end),
            metrics: Metrics {
                goodput_bps: Some(BITS_US * self.recent.len() as u64 / air),
                p99_delay_us: tail,
                pending_us: Some(0),
                queued_bytes: Some(0),
                ..Metrics::default()
            },
        })
    }
}

fn percentile99(sorted: &[u64]) -> u64 {
    sorted
        .get((sorted.len() * 99).div_ceil(100).saturating_sub(1))
        .copied()
        .unwrap_or(0)
}

fn policy() -> io::Result<Policy> {
    Ok(Policy {
        max_age_ns: nz(4_000_000)?,
        min_window_ns: nz(1_000)?,
        min_dwell_ns: 150_000,
        hysteresis_us: 25,
        starvation_ns: nz(10_000_000)?,
        fallback: Fallback {
            goodput_bps: nz(60_000_000)?,
            p99_delay_us: 200,
            pending_us: 0,
            queued_bytes: 0,
            retry_permille: 0,
            busy_permille: 0,
            power_mw: 0,
        },
        weights: Weights {
            unknown_us: 5,
            ..Weights::default()
        },
    })
}

#[derive(Debug)]
struct Replay {
    mode: Mode,
    clock: Clock,
    mld: Mld,
    priority: Priority,
    owner: tid_link::Authority,
    links: [Option<Link>; LINK_COUNT],
    radios: [Radio; 2],
    current: Option<Current>,
    queue: VecDeque<Packet>,
    done: Vec<Option<u64>>,
    latency: Vec<u64>,
    next_arrival: usize,
    next_delivery: usize,
    in_window: usize,
    selection_changes: usize,
    peak_queue: usize,
    residency: u16,
    now: u64,
}

impl Replay {
    fn new(mode: Mode) -> io::Result<Self> {
        let clock = Clock {
            domain: nz(1)?,
            hz: nz(1_000_000)?,
        };
        let mld = Mld {
            device: nz(1)?,
            interface: nz(2)?,
            peer: nz(3)?,
            local: Address::new([2, 0, 0, 0, 0, 1]).ok_or_else(|| invalid("local"))?,
            remote: Address::new([2, 0, 0, 0, 0, 2]).ok_or_else(|| invalid("peer"))?,
        };
        let mut links = [None; LINK_COUNT];
        let mut topology = [None; LINK_COUNT];
        for number in 0..2u8 {
            let lifetime = nz(10 + u64::from(number))?;
            let radio = nz(20 + u64::from(number))?;
            let bit = 1 << number;
            let conflict = if mode == Mode::Nstr { 3 } else { bit };
            links[usize::from(number)] = Some(Link {
                id: Id {
                    mld,
                    number,
                    lifetime,
                },
                radio,
                admission: Admission::Unavailable,
                tx_conflicts: Some(Conflict {
                    tx: conflict,
                    rx: conflict,
                }),
                prepare_conflicts: None,
                observation: None,
                eligible_since: None,
                last_service: None,
            });
            topology[usize::from(number)] = Some(tid_link::Link {
                incarnation: lifetime,
                clock: Clock {
                    domain: lifetime,
                    hz: clock.hz,
                },
            });
        }
        Ok(Self {
            mode,
            clock,
            mld,
            priority: Priority {
                tid: Tid::new(0).ok_or_else(|| invalid("TID"))?,
                ac: Ac::BestEffort,
            },
            owner: check(tid_link::Authority::new(mld.peer, &topology))?,
            links,
            radios: [Radio::default(), Radio::default()],
            current: None,
            queue: VecDeque::new(),
            done: vec![None; COUNT],
            latency: Vec::with_capacity(COUNT),
            next_arrival: 0,
            next_delivery: 0,
            in_window: 0,
            selection_changes: 0,
            peak_queue: 0,
            residency: 3,
            now: 0,
        })
    }

    fn phase(&mut self, phase: Phase) -> io::Result<()> {
        let resident = phase.resident
            & match self.mode {
                Mode::Single0 => 1,
                Mode::Single1 => 2,
                Mode::Str | Mode::Nstr => 3,
            };
        for (number, link) in self.links[..2].iter_mut().enumerate() {
            let link = link.as_mut().ok_or_else(|| invalid("link"))?;
            let bit = 1 << number;
            if (self.residency ^ resident) & bit != 0 {
                check(self.owner.set_disabled(
                    link.id.number,
                    link.id.lifetime,
                    resident & bit == 0,
                ))?;
                // A residency discontinuity invalidates the old rate window.
                self.radios[number].recent.clear();
            }
            link.admission = if resident & bit != 0 {
                Admission::Resident
            } else {
                Admission::Unavailable
            };
        }
        self.residency = resident;
        Ok(())
    }

    fn complete(&mut self) -> io::Result<()> {
        for radio in &mut self.radios {
            if let Some(packet) = radio.complete(self.now)
                && self.done[packet.sequence].replace(self.now).is_some()
            {
                return Err(invalid("duplicate original owner completion"));
            }
        }
        while self
            .done
            .get(self.next_delivery)
            .is_some_and(Option::is_some)
        {
            let arrived = self.next_delivery as u64 * ARRIVAL_US;
            self.latency.push(self.now - arrived);
            self.in_window += usize::from(self.now <= HORIZON);
            self.next_delivery += 1;
        }
        Ok(())
    }

    fn enqueue(&mut self) {
        while self.next_arrival < COUNT && self.next_arrival as u64 * ARRIVAL_US <= self.now {
            self.queue.push_back(Packet {
                sequence: self.next_arrival,
                arrived: self.next_arrival as u64 * ARRIVAL_US,
            });
            self.next_arrival += 1;
        }
        self.peak_queue = self.peak_queue.max(self.queue.len());
    }

    fn dispatch(&mut self, phase: Phase, policy: &Policy) -> io::Result<()> {
        while let Some(packet) = self.queue.front().copied() {
            // Model a bounded logical peer/TID reorder window, not a new
            // per-link sequence allocator or a re-route of in-flight packets.
            if packet.sequence - self.next_delivery >= REORDER_WINDOW {
                break;
            }
            let mut active = 0;
            for (number, radio) in self.radios.iter().enumerate() {
                let link = self.links[number].as_mut().ok_or_else(|| invalid("link"))?;
                link.observation = radio.observe(link, self.clock);
                if radio.flight.is_some() {
                    active |= 1 << number;
                }
            }
            let mapping = check(self.owner.eligibility(Direction::Uplink, 0, &[]))?;
            let decision = check(link_policy::select(
                &Snapshot {
                    mld: self.mld,
                    mapping: &mapping,
                    direction: Direction::Uplink,
                    priority: self.priority,
                    now: stamp(self.clock, self.now),
                    ordering: 3,
                    activity: Activity { tx: active, rx: 0 },
                    links: &self.links,
                    current: self.current,
                },
                policy,
                Head {
                    bytes: NonZeroU32::new(BYTES).ok_or_else(|| invalid("payload"))?,
                    deadline: Some(stamp(self.clock, packet.arrived + 3000)),
                },
            ))?;
            let choice = match decision {
                Decision::Transmit(choice) => choice,
                Decision::Hold => break,
                Decision::Prepare(_) => {
                    return Err(invalid("unexpected prepare in resident-only model"));
                }
            };
            let permit = check(self.owner.permit(
                choice.id.number,
                choice.id.lifetime,
                choice.direction,
                choice.priority.tid.get(),
                &[],
            ))?;
            check(self.owner.validate(permit, &[]))?;
            let number = usize::from(choice.id.number);
            let radio = &mut self.radios[number];
            if radio.flight.is_some() {
                return Err(invalid("physical publication conflict"));
            }
            if self.current.is_none_or(|current| current.id != choice.id) {
                self.selection_changes += usize::from(self.current.is_some());
                self.current = Some(Current {
                    id: choice.id,
                    since: stamp(self.clock, self.now),
                });
            }
            self.queue.pop_front();
            radio.sent += 1;
            radio.flight = Some(Flight {
                packet,
                start: self.now,
                end: self
                    .now
                    .checked_add(u64::from(phase.service[number]))
                    .ok_or_else(|| invalid("terminal time overflow"))?,
            });
        }
        Ok(())
    }

    fn run(&mut self, trace: &[Phase], policy: &Policy) -> io::Result<()> {
        let mut index = 0;
        while self.next_delivery < COUNT {
            while trace
                .get(index + 1)
                .is_some_and(|phase| phase.at <= self.now)
            {
                index += 1;
            }
            let phase = trace[index];
            self.complete()?;
            self.enqueue();
            self.phase(phase)?;
            self.dispatch(phase, policy)?;
            if self.next_delivery == COUNT {
                break;
            }
            let arrival =
                (self.next_arrival < COUNT).then_some(self.next_arrival as u64 * ARRIVAL_US);
            let terminal = self
                .radios
                .iter()
                .filter_map(|r| r.flight.map(|f| f.end))
                .min();
            let change = trace.get(index + 1).map(|p| p.at);
            let next = arrival
                .into_iter()
                .chain(terminal)
                .chain(change)
                .min()
                .ok_or_else(|| invalid("trace cannot drain"))?;
            if next <= self.now {
                return Err(invalid("nonmonotonic event"));
            }
            self.now = next;
        }
        if self.radios.iter().map(|r| r.sent).sum::<usize>() != COUNT
            || self.latency.len() != COUNT
            || !self.queue.is_empty()
            || self.radios.iter().any(|r| r.flight.is_some())
        {
            return Err(invalid("owner conservation"));
        }
        self.latency.sort_unstable();
        let rate = self.in_window as u64 * BITS_US / HORIZON;
        let p99 = percentile99(&self.latency);
        println!(
            "{:?},{COUNT},{},{rate},{p99},{},{},{},{},{}",
            self.mode,
            self.in_window,
            self.now,
            self.peak_queue,
            self.selection_changes,
            self.radios[0].sent,
            self.radios[1].sent
        );
        Ok(())
    }
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let trace = match args.next().as_deref() {
        None => DEFAULT_TRACE.to_vec(),
        Some("--trace") => read_trace(io::stdin().lock())?,
        Some(_) => return Err(invalid("usage: link_policy_replay [--trace]")),
    };
    if args.next().is_some() {
        return Err(invalid("extra argument"));
    }
    let policy = policy()?;
    println!(
        "mode,offered,delivered_in_window,goodput_bps,p99_delivery_us,drained_at_us,peak_queue,selection_changes,link0,link1"
    );
    for mode in [Mode::Single0, Mode::Single1, Mode::Str, Mode::Nstr] {
        Replay::new(mode)?.run(&trace, &policy)?;
    }
    Ok(())
}
