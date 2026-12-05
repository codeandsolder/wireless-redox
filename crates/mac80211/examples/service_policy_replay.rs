// SPDX-License-Identifier: GPL-2.0-only
//! Deterministic synthetic competing-traffic replay using the real TXQ core.
//! This is a model, not an RF measurement or a firmware capability claim.

use std::{
    collections::VecDeque,
    fmt::Debug,
    io,
    num::{NonZeroU16, NonZeroU32, NonZeroU64},
};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::{
    service_policy::{
        Authority, Capacity, Contract, Delegation, Flow, Install, Observation, Policy, Pressure,
        Resource, Slot, Targets, Ticket,
    },
    telemetry::{Clock, Stamp},
    tx_scheduler::{
        Ac, Completion, Limits, OwnerId, OwnerKind, OwnerSlot, PacketSlot, Policy as TxPolicy,
        QueueId, QueueKey, QueueSlot, Scheduler, Selection, Traffic,
    },
};

const FLOWS: usize = 4;
const TICK_US: u64 = 1000;
const WINDOW_US: u64 = 10_000;
const WINDOWS: u64 = 200;
const QUEUE_LIMIT: usize = 128;
const RESOURCE: Resource = Resource {
    device: NonZeroU64::MIN,
    domain: NonZeroU64::MIN,
};

type Tx = Scheduler<Packet, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<Packet>>>;
type Contracts = Authority<Vec<Slot>>;

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

fn check<T, E: Debug>(result: Result<T, E>) -> io::Result<T> {
    result.map_err(|error| io::Error::other(format!("{error:?}")))
}

fn nz32(value: u32) -> io::Result<NonZeroU32> {
    NonZeroU32::new(value).ok_or_else(|| invalid("zero extent"))
}

fn nz(value: u64) -> io::Result<NonZeroU64> {
    NonZeroU64::new(value).ok_or_else(|| invalid("zero identity"))
}

#[derive(Clone, Copy, Debug)]
struct Packet {
    id: u64,
    arrived: u64,
}

#[derive(Clone, Copy, Default)]
struct Counters {
    offered: u64,
    dropped: u64,
    delivered: u64,
    failed: u64,
    air: u64,
    bytes: u64,
}

struct Peer {
    flow: Flow,
    owner: OwnerId,
    queue: QueueId,
    size: u32,
    // Observability metadata only. The original packets reside in TXQ.
    fifo: VecDeque<u64>,
    last_service: Option<u64>,
    last_gap: Option<u64>,
    max_gap: u64,
    totals: Counters,
    interval: Counters,
    latency: Vec<u64>,
}

impl Peer {
    fn enqueue(&mut self, tx: &mut Tx, at: u64, count: u32) -> io::Result<()> {
        for _ in 0..count {
            self.totals.offered += 1;
            if self.fifo.len() == QUEUE_LIMIT {
                self.totals.dropped += 1;
                continue;
            }
            check(tx.enqueue(
                self.queue,
                Packet {
                    id: self.totals.offered,
                    arrived: at,
                },
                at,
            ))?;
            if self.fifo.is_empty() {
                self.last_gap = Some(at);
            }
            self.fifo.push_back(at);
        }
        Ok(())
    }

    fn account_gap(&mut self, at: u64) {
        if let Some(start) = self.last_gap {
            self.max_gap = self.max_gap.max(at - start);
        }
    }

    fn transmit(&mut self, tx: &mut Tx, duration: u32, at: u64) -> io::Result<()> {
        let dispatch = check(tx.reserve(self.queue, |_| duration))?;
        let (packet, ticket) = dispatch.into_parts();
        let receipt = check(tx.prepare_publication(ticket))?;
        check(tx.arm(receipt))?;
        check(tx.complete(receipt, Completion::Measured(duration), at))?;
        if self.fifo.pop_front() != Some(packet.arrived) {
            return Err(invalid("original FIFO ordering changed"));
        }
        self.account_gap(at);
        self.last_gap = (!self.fifo.is_empty()).then_some(at);
        self.last_service = Some(at);
        // Same per-packet loss trace for both runs; measured airtime includes
        // the modeled protocol/retry overhead whether ACKed or not.
        let acked = packet.id % 37 != 0;
        for counters in [&mut self.totals, &mut self.interval] {
            counters.air += u64::from(duration);
            if acked {
                counters.delivered += 1;
                counters.bytes += u64::from(self.size);
            } else {
                counters.failed += 1;
            }
        }
        if acked {
            self.latency.push(at - packet.arrived);
        }
        Ok(())
    }

    fn observation(&self, clock: Clock, end: u64) -> Observation {
        let stamp = |ticks| Stamp { clock, ticks };
        Observation {
            resource: RESOURCE,
            flow: self.flow,
            start: stamp(end - WINDOW_US),
            end: stamp(end),
            acked_bytes: Some(self.interval.bytes),
            airtime_us: Some(self.interval.air),
            queued_bytes: self.fifo.len() as u64 * u64::from(self.size),
            oldest: self.fifo.front().copied().map(stamp),
            last_service: self.last_service.map(stamp),
        }
    }

    fn report(&mut self, mode: &str, index: usize) -> io::Result<()> {
        let c = self.totals;
        if c.offered != c.delivered + c.failed + c.dropped + self.fifo.len() as u64 {
            return Err(invalid("packet conservation"));
        }
        self.latency.sort_unstable();
        let p99 = self
            .latency
            .get((self.latency.len() * 99).div_ceil(100).saturating_sub(1))
            .copied()
            .unwrap_or(0);
        println!(
            "{mode},{index},{},{},{},{},{},{},{},{p99},{}",
            c.offered,
            c.delivered,
            c.failed,
            c.dropped,
            self.fifo.len(),
            c.bytes * 8 * 1_000_000 / (WINDOWS * WINDOW_US),
            c.air,
            self.max_gap
        );
        Ok(())
    }
}

fn make_tx() -> io::Result<(Tx, Vec<Peer>)> {
    let limits = Limits::new(400, 1200).ok_or_else(|| invalid("limits"))?;
    let mut tx = check(Scheduler::new(
        NonZeroU64::MIN,
        TxPolicy {
            aql: true,
            tx_airtime: true,
            rx_airtime: true,
            threshold: 2500,
            limits: [limits; 4],
            weight: NonZeroU16::new(256).ok_or_else(|| invalid("weight"))?,
            active_us: 100_000,
        },
        (0..FLOWS).map(|_| OwnerSlot::default()).collect::<Vec<_>>(),
        (0..FLOWS).map(|_| QueueSlot::default()).collect::<Vec<_>>(),
        (0..FLOWS * QUEUE_LIMIT)
            .map(|_| PacketSlot::default())
            .collect::<Vec<_>>(),
    ))?;
    let tid = Tid::new(0).ok_or_else(|| invalid("TID"))?;
    let mut peers = Vec::new();
    for index in 0..FLOWS {
        let owner = check(tx.add_owner(OwnerKind::Peer))?;
        let queue = check(tx.add_queue(QueueKey {
            owner,
            link: Some(0),
            traffic: Traffic::Data(tid),
        }))?;
        peers.push(Peer {
            flow: Flow {
                interface: NonZeroU64::MIN,
                peer: nz(index as u64 + 1)?,
                tid,
            },
            owner,
            queue,
            size: if index == 0 { 1200 } else { 1500 },
            fifo: VecDeque::new(),
            last_service: None,
            last_gap: None,
            max_gap: 0,
            totals: Counters::default(),
            interval: Counters::default(),
            latency: Vec::new(),
        });
    }
    Ok((tx, peers))
}

fn arrivals(index: usize, tick: u64, saturated: bool) -> u32 {
    match index {
        // Periodic interactive bursts, with alternating inter-burst spacing.
        0 => {
            if tick % 16 == 0 || tick % 16 == 7 {
                if saturated { 14 } else { 6 }
            } else {
                0
            }
        }
        1 => {
            if saturated || tick % 2 == 0 {
                2
            } else {
                0
            }
        }
        2 => {
            if tick % 3 == 0 {
                3
            } else {
                u32::from(saturated)
            }
        }
        _ => {
            if tick % 5 == 0 {
                4
            } else {
                u32::from(saturated)
            }
        }
    }
}

fn durations(window: u64) -> [u32; FLOWS] {
    if (80..120).contains(&window) {
        [208, 260, 304, 232]
    } else {
        [128, 160, 224, 144]
    }
}

fn medium(window: u64) -> u32 {
    if (80..120).contains(&window) {
        350
    } else {
        900
    }
}

#[derive(Default)]
struct Hint {
    air: u32,
    bytes: u32,
    used: u64,
}

fn serve_tick(
    tx: &mut Tx,
    peers: &mut [Peer],
    durations: [u32; FLOWS],
    start: u64,
    usable: u32,
    hint: &mut Hint,
) -> io::Result<()> {
    let mut now = start;
    let end = start + u64::from(usable);
    let mut round = tx.start_round(Ac::BestEffort);
    // Each iteration either sends an actual original owner, progresses
    // scheduler debt/rotation, or ends the tick. A finite guard detects bugs.
    for _ in 0..512 {
        if !round || now >= end {
            return Ok(());
        }
        match check(tx.next_queue(Ac::BestEffort))? {
            Selection::Blocked => round = tx.start_round(Ac::BestEffort),
            Selection::Retry => (),
            Selection::Ready(queue) => {
                let index = peers
                    .iter()
                    .position(|p| p.queue == queue)
                    .ok_or_else(|| invalid("unknown queue"))?;
                let peer = &mut peers[index];
                let duration = durations[index];
                if peer.fifo.is_empty() {
                    check(tx.return_queue(queue, now))?;
                    continue;
                }
                if now + u64::from(duration) > end {
                    check(tx.return_queue(queue, now))?;
                    // No smaller-frame bypass: both policies preserve the
                    // same hardware TXOP cutoff.
                    return Ok(());
                }
                now += u64::from(duration);
                peer.transmit(tx, duration, now)?;
                if index == 0 {
                    while !peer.fifo.is_empty()
                        && hint.air >= duration
                        && hint.bytes >= peer.size
                        && now + u64::from(duration) <= end
                    {
                        // Only an already-selected FIFO may consume its hint.
                        // Normal AQL applies; actual airtime can carry the
                        // peer into debt, reducing its future eligibility.
                        now += u64::from(duration);
                        peer.transmit(tx, duration, now)?;
                        hint.air -= duration;
                        hint.bytes -= peer.size;
                        hint.used += u64::from(duration);
                    }
                }
                check(tx.return_queue(queue, now))?;
            }
        }
    }
    Err(invalid("bounded scheduler replay did not progress"))
}

struct Service {
    authority: Contracts,
    contract: Contract,
    clock: Clock,
    ticket: Option<Ticket>,
    overloaded: u64,
    unqualified: u64,
    issued: u64,
    consumed: u64,
}

impl Service {
    fn new(saturated: bool) -> io::Result<Self> {
        let clock = Clock {
            domain: nz(2)?,
            hz: nz(1_000_000)?,
        };
        let policy = Policy::new(nz32(1000)?, nz32(50_000)?, 250, 200, nz32(1800)?)
            .ok_or_else(|| invalid("policy"))?;
        let contract = Contract::new(
            nz(if saturated { 18_000_000 } else { 8_000_000 })?,
            Targets {
                minimum_bps: if saturated { 16_000_000 } else { 7_000_000 },
                interval_us: Some(nz32(5000)?),
                burst_bytes: Some(nz32(12_000)?),
                delay_us: Some(nz32(10_000)?),
            },
        )
        .ok_or_else(|| invalid("contract"))?;
        Ok(Self {
            authority: check(Authority::new(
                RESOURCE,
                NonZeroU64::MIN,
                clock,
                policy,
                vec![Slot::default()],
            ))?,
            clock,
            contract,
            ticket: None,
            overloaded: 0,
            unqualified: 0,
            issued: 0,
            consumed: 0,
        })
    }

    fn boundary(&mut self, peer: &Peer, window: u64, enabled: bool) -> io::Result<Hint> {
        let now = Stamp {
            clock: self.clock,
            ticks: window * WINDOW_US,
        };
        check(self.authority.capacity(
            Capacity {
                resource: RESOURCE,
                at: now,
                available_us_per_second: Some(medium(window) * 1000),
            },
            now,
        ))?;
        if window == 0 {
            return Ok(Hint::default());
        }
        let observation = peer.observation(self.clock, now.ticks);
        if let Some(ticket) = self.ticket {
            check(self.authority.observe(ticket, observation, now))?;
        } else {
            let op = check(self.authority.request(
                peer.flow,
                self.contract,
                Delegation::Host,
                observation,
                now,
            ))?;
            check(
                self.authority
                    .finish_install(op, Install::Accepted(self.contract), now),
            )?;
            self.ticket = Some(op.ticket());
        }
        let mut hint = Hint::default();
        let assessment = check(self.authority.advise_round(now, |_, advice| {
            hint.air = advice.extra_airtime_us;
            hint.bytes = advice.burst_bytes.map_or(u32::MAX, NonZeroU32::get);
        }))?;
        match assessment.pressure {
            Pressure::Overloaded => self.overloaded += 1,
            Pressure::Unqualified => self.unqualified += 1,
            Pressure::WithinBudget => (),
        }
        if assessment.pressure != Pressure::WithinBudget && hint.air != 0 {
            return Err(invalid(
                "boost issued under unqualified/overloaded capacity",
            ));
        }
        self.issued += u64::from(hint.air);
        if !enabled {
            hint.air = 0;
        }
        Ok(hint)
    }
}

fn replay(enabled: bool, saturated: bool) -> io::Result<()> {
    let (mut tx, mut peers) = make_tx()?;
    let mut service = Service::new(saturated)?;
    for window in 0..WINDOWS {
        let mut hint = service.boundary(&peers[0], window, enabled)?;
        for peer in &mut peers {
            peer.interval = Counters::default();
        }
        for tick in window * 10..(window + 1) * 10 {
            let now = tick * TICK_US;
            for (index, peer) in peers.iter_mut().enumerate() {
                peer.enqueue(&mut tx, now, arrivals(index, tick, saturated))?;
            }
            serve_tick(
                &mut tx,
                &mut peers,
                durations(window),
                now,
                medium(window),
                &mut hint,
            )?;
            for peer in &mut peers {
                peer.account_gap(now + TICK_US);
            }
        }
        service.consumed += hint.used;
    }
    let mode = match (saturated, enabled) {
        (true, false) => "saturated-baseline",
        (true, true) => "saturated-advised",
        (false, false) => "mixed-baseline",
        (false, true) => "mixed-advised",
    };
    for (index, peer) in peers.iter_mut().enumerate() {
        if check(tx.airtime(peer.owner, Ac::BestEffort))?.tx_us != peer.totals.air {
            return Err(invalid("fairness accounting changed"));
        }
        peer.report(mode, index)?;
    }
    println!(
        "# {mode}: overload_windows={}, unqualified_windows={}, issued_us={}, consumed_us={}",
        service.overloaded, service.unqualified, service.issued, service.consumed
    );
    Ok(())
}

fn main() -> io::Result<()> {
    println!(
        "mode,flow,offered,acked,failed,queue_dropped,pending,goodput_bps,airtime_us,p99_us,max_backlogged_gap_us"
    );
    for saturated in [false, true] {
        replay(false, saturated)?;
        replay(true, saturated)?;
    }
    Ok(())
}
