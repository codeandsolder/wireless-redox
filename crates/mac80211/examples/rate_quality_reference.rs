// SPDX-License-Identifier: GPL-2.0-only
//! Original Linux retry-chain differential fixtures. Native metrics distinguish
//! this inferred attempt accounting from exact per-transmission observations.

use std::{
    env,
    fs::File,
    io::{self, BufWriter, Write},
    num::NonZeroU32,
};
use wireless_mac80211::rate_quality::{
    Index, Phy, Rate,
    chain::{Ack, Chain, Stage},
};

const fn rate(idx: u8) -> Rate {
    Rate {
        phy: Phy::Ht,
        index: Index::Mcs(idx),
        format: None,
        nss: None,
        gi_ns: None,
        width_mhz: None,
        allocation: None,
        mode: None,
        ldpc: None,
        stbc: None,
        dcm: None,
        beamformed: None,
    }
}

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> io::Result<T> {
    r.map_err(|e| io::Error::other(format!("{e:?}")))
}

fn nz(n: u32) -> io::Result<NonZeroU32> {
    NonZeroU32::new(n).ok_or_else(|| io::Error::other("zero count"))
}

fn emit(
    cases: &mut impl Write,
    out: &mut impl Write,
    modern: bool,
    kind: u8,
    mpdus: u32,
    acked: u32,
    stages: &[Stage],
) -> io::Result<()> {
    write!(
        cases,
        "{kind} {} {mpdus} {acked} {}",
        u8::from(modern),
        stages.len()
    )?;
    for stage in stages {
        let Index::Mcs(idx) = stage.rate.index else {
            return Err(io::Error::other("invalid fixture index"));
        };
        write!(cases, " {idx} {}", stage.tries)?;
    }
    writeln!(cases)?;
    let ack = match kind {
        0 => Ack::NotRequested,
        1 => Ack::MissingAggregate,
        2 => Ack::Single(false),
        3 => Ack::Single(true),
        _ => Ack::Aggregate {
            mpdus: nz(mpdus)?,
            acked,
        },
    };
    let chain = check(Chain::new(stages, ack))?;
    for idx in 0..8 {
        if idx != 0 {
            write!(out, " ")?;
        }
        let estimate = match &chain {
            Some(chain) => check(chain.estimate_for(rate(idx)))?,
            None => None,
        };
        if let Some(f) = estimate {
            write!(out, "{} {}", f.count, f.total)?;
        } else {
            write!(out, "0 0")?;
        }
    }
    writeln!(out)
}

fn main() -> io::Result<()> {
    let path = env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("missing fixture path"))?;
    let mut cases = BufWriter::new(File::create(path)?);
    let mut out = BufWriter::new(io::stdout().lock());
    for modern in [false, true] {
        let limit = if modern { 255 } else { 31 };
        // Full count range with independent aggregate length and ACK boundary
        // values. Each original 16-bit accumulator remains representable.
        for mpdus in 1..=255 {
            for tries in [1, 2, 3, 7, 15, 31, 63, 127, 255]
                .into_iter()
                .filter(|n| *n <= limit)
            {
                for acked in [0, 1, mpdus / 2, mpdus] {
                    let stage = Stage {
                        rate: rate(5),
                        tries: nz(tries)?,
                    };
                    emit(&mut cases, &mut out, modern, 4, mpdus, acked, &[stage])?;
                }
            }
        }
        let count = if modern { 8 } else { 4 };
        // Repeated rates, mixed rates, empty chains, both status layouts and
        // absent aggregate reports. Max total <= 8 * 31 * 255 < 2^16.
        for seed in 0_u8..64 {
            for len in 0..=count {
                let mut stages = Vec::new();
                for i in 0..len {
                    stages.push(Stage {
                        rate: rate((seed + i * (seed % 4)) % 8),
                        tries: nz(u32::from((seed + i) % 31 + 1))?,
                    });
                }
                for kind in 0..=4 {
                    for mpdus in [1, 16, 63, 255] {
                        emit(
                            &mut cases,
                            &mut out,
                            modern,
                            kind,
                            mpdus,
                            mpdus / 2,
                            &stages,
                        )?;
                    }
                }
            }
        }
    }
    cases.flush()?;
    out.flush()
}
