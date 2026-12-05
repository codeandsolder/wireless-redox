// SPDX-License-Identifier: GPL-2.0-only
//! Offline replay of wireless telemetry records.
//!
//! Input: one line of 16 decimal u64 words per record, optionally followed by
//! "stats STREAM RECORDED OVERWRITTEN DRAINED RETAINED". Stream and sequence
//! identify duplicate exports; conflicting duplicates are rejected.
//! Binary input: --binary, fixed 128-byte little-endian frames.
//! Legacy import: `--legacy-mt7925 NONZERO_CAPTURE_EPOCH`, one original
//! monotonic ftrace file on stdin. Raw BSS/WCID are deliberately unqualified.
//! --benchmark measures preallocated overwrite-oldest recording on this host.

#[path = "telemetry_replay/alignment.rs"]
mod alignment;
#[path = "telemetry_replay/analysis.rs"]
mod analysis;
#[path = "telemetry_replay/legacy.rs"]
mod legacy;
#[path = "telemetry_replay/report.rs"]
mod report;
#[cfg(test)]
#[path = "telemetry_replay/tests.rs"]
mod tests;

use analysis::Log;
use std::{
    hint::black_box,
    io::{self, BufRead, Read, Write},
    num::NonZeroU64,
    str::{FromStr, SplitWhitespace},
    time::Instant,
};
use wireless_mac80211::telemetry::{
    Clock, ENCODED_LEN, Event, Export, Record, Recorder, Sample, Scope, Stamp, Stats, WORDS,
};

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn token<T: FromStr>(tokens: &mut SplitWhitespace<'_>) -> io::Result<T> {
    tokens
        .next()
        .ok_or_else(|| invalid("missing field"))?
        .parse()
        .map_err(|_| invalid("invalid field"))
}

fn parse(input: impl BufRead) -> io::Result<Log> {
    let mut log = Log::default();
    for line in input.lines() {
        let line = line?;
        let mut tokens = line.split_whitespace();
        let Some(first) = tokens.next() else {
            continue;
        };
        if first.starts_with('#') {
            continue;
        }
        if first == "stats" {
            let stream = token(&mut tokens)?;
            let stats = Stats {
                recorded: token(&mut tokens)?,
                overwritten: token(&mut tokens)?,
                drained: token(&mut tokens)?,
                retained: token(&mut tokens)?,
            };
            log.snapshot(stream, stats).map_err(invalid)?;
        } else {
            let mut words = [0; WORDS];
            words[0] = first.parse().map_err(io::Error::other)?;
            for word in &mut words[1..] {
                *word = token(&mut tokens)?;
            }
            let frame =
                Export::from_words(words).map_err(|e| io::Error::other(format!("{e:?}")))?;
            log.accept(frame).map_err(invalid)?;
        }
        if tokens.next().is_some() {
            return Err(invalid("extra field"));
        }
    }
    Ok(log)
}

fn parse_binary(mut input: impl Read) -> io::Result<Log> {
    let mut log = Log::default();
    let mut bytes = [0; ENCODED_LEN];
    loop {
        match input.read(&mut bytes[..1]) {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        input.read_exact(&mut bytes[1..])?;
        let frame =
            Export::from_le_bytes(&bytes).map_err(|e| io::Error::other(format!("{e:?}")))?;
        log.accept(frame).map_err(invalid)?;
    }
    Ok(log)
}

fn benchmark(out: &mut impl Write) -> io::Result<()> {
    const EVENTS: u64 = 5_000_000;
    const SLOTS: usize = 4096;
    let mut recorder = Recorder::new(NonZeroU64::MIN, vec![None; SLOTS])
        .map_err(|(e, _)| io::Error::other(format!("{e:?}")))?;
    let scope = Scope {
        device: NonZeroU64::MIN,
        radio: NonZeroU64::MIN,
        interface: NonZeroU64::new(2),
        link: NonZeroU64::new(3),
        peer: NonZeroU64::new(4),
    };
    let clock = Clock {
        domain: NonZeroU64::MIN,
        hz: NonZeroU64::MIN,
    };
    let event = Event::RxDelivered { bytes: 1500 };
    for pass in 0..3 {
        let start = Instant::now();
        for ticks in 0..EVENTS {
            black_box(&mut recorder)
                .record(black_box(Sample {
                    at: Stamp { clock, ticks },
                    scope,
                    event,
                }))
                .map_err(|e| io::Error::other(format!("{e:?}")))?;
        }
        let elapsed_ns = start.elapsed().as_nanos();
        black_box(&recorder);
        writeln!(
            out,
            "BENCH pass={pass} events={EVENTS} slots={SLOTS} slot_bytes={} total_ns={elapsed_ns} ps_per_event={}",
            std::mem::size_of::<Option<Record>>(),
            elapsed_ns.saturating_mul(1000) / u128::from(EVENTS)
        )?;
    }
    writeln!(out, "BENCH final {:?}", recorder.stats())
}

fn main() -> io::Result<()> {
    let mut args = std::env::args().skip(1);
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let log = match args.next().as_deref() {
        None => parse(io::stdin().lock())?,
        Some("--binary") => parse_binary(io::stdin().lock())?,
        Some("--legacy-mt7925") => {
            let epoch = args
                .next()
                .ok_or_else(|| invalid("missing capture epoch"))?
                .parse()
                .map_err(io::Error::other)?;
            let (log, stats) = legacy::import(io::stdin().lock(), epoch)?;
            writeln!(
                output,
                "LEGACY {stats:?} (filtered subset; no qualified packet/link identity)"
            )?;
            log
        }
        Some("--benchmark") if args.next().is_none() => return benchmark(&mut output),
        _ => {
            return Err(invalid(
                "usage: telemetry_replay [--binary | --legacy-mt7925 EPOCH | --benchmark]",
            ));
        }
    };
    if args.next().is_some() {
        return Err(invalid("unexpected arguments"));
    }
    let mut report = analysis::analyze(&log);
    report::write(&mut output, &log, &mut report)
}
