// SPDX-License-Identifier: GPL-2.0-only
//! Replay a common WMM/AQL/weighted TXQ trace against the pinned C scheduler.

use std::{
    fmt::Debug,
    io::{self, BufRead, Write},
    num::{NonZeroU16, NonZeroU64},
    str::{FromStr, SplitWhitespace},
};
use wireless_ieee80211::qos::Tid;
use wireless_mac80211::tx_scheduler::{
    Ac, Completion, Error, Limits, OwnerId, OwnerKind, OwnerSlot, PacketSlot, Policy, QueueId,
    QueueKey, QueueSlot, Receipt, Scheduler, Selection, Traffic, Wmm, estimate_us,
};

const PEERS: usize = 3;
const QUEUES: usize = 10;
const PACKETS: usize = 16_384;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn check<T, E: Debug>(result: Result<T, E>) -> io::Result<T> {
    result.map_err(|error| io::Error::other(format!("{error:?}")))
}

fn token<T: FromStr>(tokens: &mut SplitWhitespace<'_>) -> io::Result<T> {
    tokens
        .next()
        .ok_or_else(|| invalid("missing trace field"))?
        .parse()
        .map_err(|_| invalid("invalid trace field"))
}

type TraceScheduler = Scheduler<u32, Vec<OwnerSlot>, Vec<QueueSlot>, Vec<PacketSlot<u32>>>;

struct Trace {
    scheduler: TraceScheduler,
    owners: Vec<OwnerId>,
    queues: Vec<QueueId>,
    pending: Vec<(u32, Receipt)>,
}

impl Trace {
    fn new() -> io::Result<Self> {
        let owners = (0..=PEERS).map(|_| OwnerSlot::default()).collect();
        let queues = (0..QUEUES).map(|_| QueueSlot::default()).collect();
        let packets = (0..PACKETS).map(|_| PacketSlot::default()).collect();
        let policy = Policy {
            aql: true,
            tx_airtime: true,
            rx_airtime: true,
            threshold: 2500,
            limits: [Limits::new(400, 1200).ok_or_else(|| invalid("limits"))?; 4],
            weight: NonZeroU16::new(100).ok_or_else(|| invalid("weight"))?,
            active_us: 100_000,
        };
        let mut scheduler = check(Scheduler::new(
            NonZeroU64::MIN,
            policy,
            owners,
            queues,
            packets,
        ))?;
        let mut owners = Vec::with_capacity(PEERS + 1);
        for weight in [100, 250, 400] {
            let owner = check(scheduler.add_owner(OwnerKind::Peer))?;
            check(scheduler.set_weight(
                owner,
                NonZeroU16::new(weight).ok_or_else(|| invalid("weight"))?,
            ))?;
            owners.push(owner);
        }
        owners.push(check(scheduler.add_owner(OwnerKind::Interface))?);
        let mut queues = Vec::with_capacity(QUEUES);
        for (owner, link, tid) in [
            (0, 0, 0),
            (0, 1, 3),
            (1, 0, 0),
            (2, 0, 3),
            (0, 0, 6),
            (1, 0, 7),
            (3, 0, 0),
            (2, 0, 16),
            (1, 0, 2),
            (2, 0, 4),
        ] {
            let owner = *owners.get(owner).ok_or_else(|| invalid("owner"))?;
            let traffic = if tid == 16 {
                Traffic::Management
            } else {
                Traffic::Data(Tid::new(tid).ok_or_else(|| invalid("TID"))?)
            };
            queues.push(check(scheduler.add_queue(QueueKey {
                owner,
                link: Some(link),
                traffic,
            }))?);
        }
        Ok(Self {
            scheduler,
            owners,
            queues,
            pending: Vec::with_capacity(PACKETS),
        })
    }

    fn snapshot(&self, out: &mut impl Write) -> io::Result<()> {
        write!(out, " A {}", self.scheduler.total_pending_us())?;
        for ac in Ac::ALL {
            write!(out, " {}", self.scheduler.ac_pending_us(ac))?;
        }
        for owner in self.owners.iter().take(PEERS) {
            for ac in Ac::ALL {
                let a = check(self.scheduler.airtime(*owner, ac))?;
                write!(
                    out,
                    " {}:{}:{}:{}",
                    a.deficit_us, a.pending_us, a.tx_us, a.rx_us
                )?;
            }
        }
        for queue in &self.queues {
            write!(
                out,
                " {}",
                check(self.scheduler.queue_state(*queue))?.queued
            )?;
        }
        writeln!(out)
    }

    fn burst(
        &mut self,
        ac: Ac,
        count: u32,
        estimate: u32,
        now: u64,
        out: &mut impl Write,
    ) -> io::Result<()> {
        self.scheduler.start_round(ac);
        loop {
            let queue = match check(self.scheduler.next_queue(ac))? {
                Selection::Ready(queue) => queue,
                Selection::Retry => continue,
                Selection::Blocked => break,
            };
            let index = self
                .queues
                .iter()
                .position(|candidate| *candidate == queue)
                .ok_or_else(|| invalid("queue identity"))?;
            write!(out, " n{index}")?;
            for _ in 0..count {
                let packet = match self.scheduler.reserve(queue, |_| estimate) {
                    Ok(packet) => packet,
                    Err(Error::Empty | Error::Airtime) => break,
                    Err(error) => return Err(io::Error::other(format!("{error:?}"))),
                };
                write!(out, " d{}", packet.packet())?;
                let (packet, ticket) = packet.into_parts();
                let receipt = check(self.scheduler.prepare_publication(ticket))?;
                check(self.scheduler.arm(receipt))?;
                self.pending.push((packet, receipt));
            }
            check(self.scheduler.return_queue(queue, now))?;
        }
        Ok(())
    }

    fn complete(
        &mut self,
        selector: usize,
        actual: u32,
        now: u64,
        out: &mut impl Write,
    ) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let index = selector % self.pending.len();
        let (packet, ticket) = self.pending.swap_remove(index);
        check(
            self.scheduler
                .complete(ticket, Completion::Measured(actual), now),
        )?;
        write!(out, " c{packet}")
    }
}

fn classify(tokens: &mut SplitWhitespace<'_>, out: &mut impl Write) -> io::Result<()> {
    let up = Tid::new(token(tokens)?).ok_or_else(|| invalid("TID"))?;
    let admission_required = token(tokens)?;
    let reserved = Tid::new(token(tokens)?).filter(|tid| tid.get() < 8);
    let admitted: u8 = token(tokens)?;
    let mut tspec = [None; 4];
    if let Some(tid) = Tid::new(admitted).filter(|tid| tid.get() < 8) {
        tspec[Ac::from_tid(tid).index()] = Some(tid);
    }
    let value = Wmm {
        admission_required,
        admitted: tspec,
        reserved,
    }
    .classify(up, true, false);
    writeln!(out, "w {} {}", value.tid.get(), value.ac.index())
}

fn replay(input: impl BufRead, mut out: impl Write) -> io::Result<()> {
    let mut trace = Trace::new()?;
    for line in input.lines() {
        let line = line?;
        let mut tokens = line.split_whitespace();
        match tokens.next() {
            Some("w") => {
                classify(&mut tokens, &mut out)?;
                continue;
            }
            Some("a") => {
                writeln!(out, "a {}", estimate_us(token(&mut tokens)?))?;
                continue;
            }
            Some("e") => {
                let queue: usize = token(&mut tokens)?;
                let packet = token(&mut tokens)?;
                let now = token(&mut tokens)?;
                let queue = *trace.queues.get(queue).ok_or_else(|| invalid("queue"))?;
                check(trace.scheduler.enqueue(queue, packet, now))?;
                write!(out, "e")?;
            }
            Some("r") => {
                let ac: usize = token(&mut tokens)?;
                let ac = *Ac::ALL.get(ac).ok_or_else(|| invalid("AC"))?;
                let count = token(&mut tokens)?;
                let estimate = token(&mut tokens)?;
                let now = token(&mut tokens)?;
                write!(out, "r")?;
                trace.burst(ac, count, estimate, now, &mut out)?;
            }
            Some("c") => {
                let selector = token(&mut tokens)?;
                let actual = token(&mut tokens)?;
                let now = token(&mut tokens)?;
                write!(out, "c")?;
                trace.complete(selector, actual, now, &mut out)?;
            }
            Some("x") => {
                let owner: usize = token(&mut tokens)?;
                let tid = Tid::new(token(&mut tokens)?).ok_or_else(|| invalid("TID"))?;
                let actual = token(&mut tokens)?;
                let now = token(&mut tokens)?;
                let owner = *trace.owners.get(owner).ok_or_else(|| invalid("owner"))?;
                check(
                    trace
                        .scheduler
                        .record_airtime(owner, Ac::from_tid(tid), 0, actual, now),
                )?;
                write!(out, "x")?;
            }
            _ => return Err(invalid("unknown command")),
        }
        trace.snapshot(&mut out)?;
    }
    out.flush()
}

const fn next_random(state: &mut u32) -> u32 {
    // Deterministic full-period generator, not used for cryptography.
    *state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
    *state
}

fn generate(mut out: impl Write) -> io::Result<()> {
    for up in 0..8 {
        for mask in 0..=255 {
            for reserved in 0..=8 {
                for admitted in 0..=8 {
                    writeln!(out, "w {up} {mask} {reserved} {admitted}")?;
                }
            }
        }
    }
    for raw in 0..=u16::MAX {
        writeln!(out, "a {raw}")?;
    }
    let mut state = 0x073a_9081;
    let mut now = 1_000_000_u64;
    let mut packet = 0;
    for step in 0..16_384 {
        now += 1 + u64::from(next_random(&mut state) % 5000);
        if step % 173 == 0 {
            now += 150_000;
        }
        let choice = next_random(&mut state) >> 16;
        let a = next_random(&mut state) >> 8;
        let b = next_random(&mut state) >> 8;
        let c = next_random(&mut state) >> 8;
        match choice % 20 {
            0..=7 => {
                writeln!(out, "e {} {packet} {now}", a % 10)?;
                packet += 1;
            }
            8..=13 => writeln!(out, "r {} {} {} {now}", a % 4, 1 + b % 5, c % 5000)?,
            14..=18 => writeln!(out, "c {a} {} {now}", b % 2500)?,
            _ => writeln!(out, "x {} {} {} {now}", a % 3, b % 8, c % 1000)?,
        }
    }
    // Drain every possible published receipt, including out-of-order completions.
    for selector in 0..PACKETS {
        writeln!(out, "c {selector} 0 {now}")?;
    }
    out.flush()
}

fn main() -> io::Result<()> {
    let out = io::BufWriter::new(io::stdout().lock());
    if std::env::args().nth(1).as_deref() == Some("generate") {
        generate(out)
    } else {
        replay(io::stdin().lock(), out)
    }
}
