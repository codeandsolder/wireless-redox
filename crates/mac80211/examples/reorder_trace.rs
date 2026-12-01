// SPDX-License-Identifier: GPL-2.0-only
//! Replay a portable RX trace against the native MAC or generate a deterministic
//! trace in the original Linux implementation's non-ambiguous domain.

use std::{
    io::{self, BufRead, Write},
    str::{FromStr, SplitWhitespace},
};
use wireless_ieee80211::sequence::Sequence;
use wireless_mac80211::reorder::{
    Delivery, Event, PacketChain, Received, ReorderBuffer, Slot, Start,
};

#[derive(Debug)]
struct Packet(Vec<u32>);

impl PacketChain for Packet {
    fn append(&mut self, mut tail: Self) {
        self.0.append(&mut tail.0);
    }
}

type Window = ReorderBuffer<Packet, Vec<Slot<Packet>>>;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn token<T: FromStr>(tokens: &mut SplitWhitespace<'_>) -> io::Result<T> {
    tokens
        .next()
        .ok_or_else(|| invalid("missing trace field"))?
        .parse()
        .map_err(|_| invalid("invalid trace field"))
}

fn make_window(width: u16, start: Start) -> io::Result<Window> {
    ReorderBuffer::new((0..width).map(|_| Slot::empty()).collect(), start, 100)
        .map_err(|e| io::Error::other(format!("{e:?}")))
}

#[derive(Default)]
struct Trace {
    delivered: Vec<(char, u32)>,
    dropped: Vec<u32>,
}

impl Trace {
    fn collect(&mut self, event: Event<Packet>) {
        match event {
            Event::Deliver { packet, path, .. } => {
                let code = match path {
                    Delivery::Immediate => 'i',
                    Delivery::Deferred => 'd',
                };
                self.delivered
                    .extend(packet.0.into_iter().map(|id| (code, id)));
            }
            Event::Discard { packet, .. } => self.dropped.extend(packet.0),
        }
    }

    fn print(&mut self, window: Option<&Window>, out: &mut impl Write) -> io::Result<()> {
        let head = window.and_then(Window::head).map_or(4096, Sequence::get);
        let count = window.map_or(0, Window::buffered);
        write!(out, "H {head} C {count} D")?;
        for (code, id) in self.delivered.drain(..) {
            write!(out, " {code}{id}")?;
        }
        self.dropped.sort_unstable();
        write!(out, " X")?;
        for id in self.dropped.drain(..) {
            write!(out, " {id}")?;
        }
        writeln!(out)
    }
}

fn replay(input: impl BufRead, mut out: impl Write) -> io::Result<()> {
    let mut window = None;
    let mut trace = Trace::default();
    for line in input.lines() {
        let line = line?;
        let mut tokens = line.split_whitespace();
        match tokens.next() {
            Some("S") if window.is_none() => {
                let width = token(&mut tokens)?;
                let start = Sequence::new(token(&mut tokens)?);
                let mode: u8 = token(&mut tokens)?;
                window = Some(make_window(
                    width,
                    if mode == 0 {
                        Start::Negotiated(start)
                    } else {
                        Start::FirstFrame
                    },
                )?);
            }
            Some("E") => {
                let rx = window
                    .take()
                    .ok_or_else(|| invalid("teardown without session"))?;
                drop(rx.teardown(|event| trace.collect(event)));
            }
            op => {
                let rx = window
                    .as_mut()
                    .ok_or_else(|| invalid("operation without session"))?;
                match op {
                    Some("R") => {
                        let sequence = Sequence::new(token(&mut tokens)?);
                        let id = token(&mut tokens)?;
                        let more: u8 = token(&mut tokens)?;
                        let now = token(&mut tokens)?;
                        rx.receive(
                            Received {
                                sequence,
                                packet: Packet(vec![id]),
                                more: more != 0,
                            },
                            now,
                            |e| trace.collect(e),
                        );
                    }
                    Some("B") => rx.bar(Sequence::new(token(&mut tokens)?), |e| trace.collect(e)),
                    Some("T") => rx.release(token(&mut tokens)?, |e| trace.collect(e)),
                    _ => return Err(invalid("unknown trace operation")),
                }
            }
        }
        if tokens.next().is_some() {
            return Err(invalid("extra trace field"));
        }
        trace.print(window.as_ref(), &mut out)?;
    }
    if window.is_some() {
        return Err(invalid("unterminated session"));
    }
    out.flush()
}

struct Random(u64);

impl Random {
    const fn next(&mut self, modulus: u16) -> u16 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        let low = u16::from_le_bytes([self.0.to_le_bytes()[0], self.0.to_le_bytes()[1]]);
        low % modulus
    }
}

fn generate(mut out: impl Write) -> io::Result<()> {
    let mut random = Random(0x24af_a42e_42cd_7c9b);
    // Compare power-of-two windows through sequence wrap. Linux's absolute
    // SN modulo width does not work at wrap for other widths; those cases
    // are tested separately against the independent logical invariants.
    for width in [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024] {
        for start in [0, 4094, 1234] {
            let start = Sequence::new(start);
            let mut rx = make_window(width, Start::Negotiated(start))?;
            writeln!(out, "S {width} {} 0", start.get())?;
            let mut now = 0;
            for id in 0..2048 {
                now += u64::from(random.next(25));
                let head = rx.head().ok_or_else(|| invalid("missing head"))?;
                let kind = random.next(16);
                let distance = random.next(width);
                match kind {
                    0..=2 => {
                        writeln!(out, "T {now}")?;
                        rx.release(now, drop);
                    }
                    3 => {
                        let sequence = head.advance(distance);
                        writeln!(out, "B {}", sequence.get())?;
                        rx.bar(sequence, drop);
                    }
                    _ => {
                        let offset = match kind {
                            4 => width + distance,
                            5 => Sequence::MODULUS - distance,
                            6..=8 => 0,
                            _ => distance,
                        };
                        let sequence = head.advance(offset);
                        writeln!(out, "R {} {id} 0 {now}", sequence.get())?;
                        rx.receive(
                            Received {
                                sequence,
                                packet: Packet(vec![id]),
                                more: false,
                            },
                            now,
                            drop,
                        );
                    }
                }
            }
            writeln!(out, "E")?;
        }
    }
    // Explicit split-chain, pre-SSN, learned sequence and BAR examples
    // in the C implementation's unambiguous supported domain.
    out.write_all(b"S 8 100 0\nR 99 0 0 0\nR 102 1 1 1\nR 102 2 0 2\nR 102 3 0 3\nR 100 4 0 4\nR 101 5 0 5\nR 105 6 1 6\nR 106 7 0 7\nT 108\nE\nS 8 0 1\nR 4095 0 1 0\nR 4095 1 0 1\nR 1 2 0 2\nB 1\nT 3\nE\n")?;
    out.flush()
}

fn main() -> io::Result<()> {
    let stdout = io::BufWriter::new(io::stdout().lock());
    if std::env::args().nth(1).as_deref() == Some("generate") {
        generate(stdout)
    } else {
        replay(io::stdin().lock(), stdout)
    }
}
