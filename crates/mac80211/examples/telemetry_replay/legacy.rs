// SPDX-License-Identifier: GPL-2.0-only
//! Import the observed subset of the archived MT7925 lab ftrace format.
//! Raw BSS/WCID/PID values are not qualified link/peer/packet identities.

use super::{analysis::Log, invalid};
use std::{
    io::{self, BufRead},
    num::NonZeroU64,
};
use wireless_mac80211::telemetry::{Activity, Clock, Event, Record, Sample, Scope, Stage, Stamp};

#[derive(Debug, Default)]
pub struct Imported {
    pub absence: u64,
    pub scan_request: u64,
    pub scan_complete: u64,
    pub token_reports: u64,
    pub ignored: u64,
    pub ftrace_lost: Option<u64>,
}

fn timestamp(prefix: &str) -> io::Result<u64> {
    let value = prefix
        .split_whitespace()
        .last()
        .ok_or_else(|| invalid("missing ftrace timestamp"))?;
    let (seconds, fraction) = value
        .split_once('.')
        .ok_or_else(|| invalid("invalid ftrace timestamp"))?;
    if fraction.is_empty() || fraction.len() > 9 || !fraction.bytes().all(|c| c.is_ascii_digit()) {
        return Err(invalid("invalid ftrace timestamp fraction"));
    }
    let scale = 10_u64.pow(u32::try_from(9 - fraction.len()).map_err(io::Error::other)?);
    let secs: u64 = seconds.parse().map_err(io::Error::other)?;
    let fractional: u64 = fraction.parse().map_err(io::Error::other)?;
    secs.checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(fractional * scale))
        .ok_or_else(|| invalid("timestamp overflow"))
}

fn field<T: std::str::FromStr>(body: &str, name: &str) -> io::Result<T> {
    let value = body
        .split_whitespace()
        .find_map(|token| {
            let (key, value) = token.split_once('=').or_else(|| token.split_once(':'))?;
            (key == name).then_some(value)
        })
        .ok_or_else(|| invalid("missing legacy field"))?;
    value.parse().map_err(|_| invalid("invalid legacy field"))
}

fn absence(body: &str) -> io::Result<Event> {
    if field::<u32>(body, "tag")? != 0 || field::<u32>(body, "len")? != 8 {
        return Err(invalid("unknown BSS absence TLV geometry"));
    }
    let present = match field::<u32>(body, "absent")? {
        0 => 1,
        1 => 0,
        _ => return Err(invalid("invalid absence flag")),
    };
    Ok(Event::State {
        activity: Activity::Residency,
        id: field(body, "bss")?,
        state: present,
        detail: field(body, "quota")?,
    })
}

fn event(kind: &str, body: &str, stats: &mut Imported) -> io::Result<Option<Event>> {
    let event = match kind {
        "mt7925_lab_absence" => {
            stats.absence += 1;
            absence(body)?
        }
        "mt7925_lab_scan_req" => {
            stats.scan_request += 1;
            // Callback has no sequence. Do not invent a request/completion match.
            Event::State {
                activity: Activity::Scan,
                id: 0,
                state: 1,
                detail: field(body, "seq")?,
            }
        }
        "api_scan_completed" => {
            stats.scan_complete += 1;
            Event::State {
                activity: Activity::Scan,
                id: 0,
                state: 0,
                detail: field(body, "aborted")?,
            }
        }
        "mt7925_lab_txfree" => {
            stats.token_reports += 1;
            Event::CompletionBatch {
                stage: Stage::Token,
                id: field(body, "wcid")?,
                count: field(body, "count")?,
                detail: field(body, "status")?,
            }
        }
        _ => return Ok(None),
    };
    Ok(Some(event))
}

fn capture_loss(line: &str) -> io::Result<Option<u64>> {
    let Some(tail) = line.strip_prefix("# entries-in-buffer/entries-written:") else {
        return Ok(None);
    };
    let (buffer, written) = tail
        .split_whitespace()
        .next()
        .and_then(|s| s.split_once('/'))
        .ok_or_else(|| invalid("invalid ftrace loss header"))?;
    let buffer: u64 = buffer.parse().map_err(io::Error::other)?;
    let written: u64 = written.parse().map_err(io::Error::other)?;
    Ok(Some(written.checked_sub(buffer).ok_or_else(|| {
        invalid("inconsistent ftrace loss header")
    })?))
}

pub fn import(input: impl BufRead, epoch: NonZeroU64) -> io::Result<(Log, Imported)> {
    let mut log = Log::default();
    let mut stats = Imported::default();
    let mut mono = false;
    let mut sequence = 0_u64;
    let hz = NonZeroU64::new(1_000_000_000).ok_or_else(|| invalid("clock rate"))?;
    let clock = Clock { domain: epoch, hz };
    // These archived trials describe one client radio per file. Each file
    // receives a fresh capture-local scope; actual BSS/WCID remain raw IDs.
    let scope = Scope {
        device: epoch,
        radio: NonZeroU64::MIN,
        interface: None,
        link: None,
        peer: None,
    };
    for line in input.lines() {
        let line = line?;
        if let Some(clocks) = line.strip_prefix("TRACE_CLOCK ") {
            mono = clocks.split_whitespace().any(|c| c == "[mono]");
            if !mono {
                return Err(invalid("legacy import requires original mono clock"));
            }
        }
        if let Some(lost) = capture_loss(&line)?
            && stats.ftrace_lost.replace(lost).is_some()
        {
            return Err(invalid("multiple ftrace capture headers"));
        }
        let Some((prefix, tail)) = line.split_once(": ") else {
            stats.ignored += 1;
            continue;
        };
        let Some((kind, body)) = tail.split_once(": ") else {
            stats.ignored += 1;
            continue;
        };
        let Some(event) = event(kind, body, &mut stats)? else {
            stats.ignored += 1;
            continue;
        };
        if !mono {
            return Err(invalid("missing trace clock provenance"));
        }
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| invalid("sequence exhausted"))?;
        let sequence = NonZeroU64::new(sequence).ok_or_else(|| invalid("sequence exhausted"))?;
        let record = Record {
            stream: epoch,
            sequence,
            sample: Sample {
                at: Stamp {
                    clock,
                    ticks: timestamp(prefix)?,
                },
                scope,
                event,
            },
        };
        log.insert(record).map_err(invalid)?;
    }
    if !mono {
        return Err(invalid("missing trace clock provenance"));
    }
    Ok((log, stats))
}
