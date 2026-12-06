// SPDX-License-Identifier: GPL-2.0-only
//! Replay original Linux HE parser and native queue-number projection.
//! Linux accepts longer/malformed records; only its exact valid subset and
//! truncated prefixes are compared. Native strict validation is separate.

use std::{
    env,
    fs::File,
    io::{self, BufWriter, Write},
    num::NonZeroU8,
};
use wireless_mac80211::{
    mu_edca::{Parameters, Record},
    tx_scheduler::Ac,
};

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> io::Result<T> {
    r.map_err(|e| io::Error::other(format!("{e:?}")))
}

fn emit(cases: &mut impl Write, out: &mut impl Write, he: bool, bytes: &[u8]) -> io::Result<()> {
    write!(cases, "{} {}", u8::from(he), bytes.len())?;
    for byte in bytes {
        write!(cases, " {byte}")?;
    }
    writeln!(cases)?;
    if he && let Ok(table) = Parameters::decode(bytes) {
        write!(out, "{}", table.count())?;
        for ac in Ac::ALL {
            let r = table.record(ac);
            write!(
                out,
                " {} {} {} {} {}",
                r.aifsn(),
                r.ecw_min(),
                r.ecw_max(),
                u8::from(r.acm()),
                r.timer()
            )?;
        }
        writeln!(out, " 0 1")
    } else {
        writeln!(out, "-1 0 0")
    }
}

fn main() -> io::Result<()> {
    let path = env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("missing fixture path"))?;
    let mut cases = BufWriter::new(File::create(path)?);
    let mut out = BufWriter::new(io::stdout().lock());
    let base = check(Record::new(3, 3, 7, false, NonZeroU8::MIN))?;
    for aifsn in (0..16).filter(|&n| n != 1) {
        for min in 0..16 {
            for max in min..16 {
                for acm in [false, true] {
                    for timer in [1, 127, 255] {
                        let record = check(Record::new(
                            aifsn,
                            min,
                            max,
                            acm,
                            NonZeroU8::new(timer).ok_or_else(|| io::Error::other("timer"))?,
                        ))?;
                        let mut records = [base; 4];
                        records[usize::from((aifsn + min + max) & 3)] = record;
                        let table = Parameters::new(aifsn.wrapping_mul(17) ^ timer, records);
                        emit(&mut cases, &mut out, true, &table.payload())?;
                    }
                }
            }
        }
    }
    for qos in 0..=u8::MAX {
        let table = Parameters::new(qos, [base; 4]);
        let payload = table.payload();
        for len in 0..=payload.len() {
            for he in [false, true] {
                emit(&mut cases, &mut out, he, &payload[..len])?;
            }
        }
    }
    cases.flush()?;
    out.flush()
}
