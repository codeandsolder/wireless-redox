// SPDX-License-Identifier: GPL-2.0-only
//! Replay complete original trace captures and correlate original MCU receipt times.
//! These traces are not full packet captures: reserved bytes and negotiated
//! link identities were not logged, and must not be inferred from this replay.

use std::{
    io::{self, BufRead},
    num::NonZeroU64,
};
use wireless_mac80211::telemetry::Clock;
use wireless_mt7925::{
    cnm_residency::{self, Ingest, Owner, Report},
    mcu_rx::{Origin, Sequencer},
    pci::RingKind,
    session::{Epoch, Session},
    station::Registry,
    transport::{Received, Routed},
};

#[path = "cnm_residency_replay/trace.rs"]
mod trace;

use trace::{Context, Envelope, Event as TraceEvent};

fn clock() -> Result<Clock, String> {
    Ok(Clock {
        domain: NonZeroU64::MIN,
        hz: number(1_000_000)?,
    })
}

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn number(n: u64) -> Result<NonZeroU64, String> {
    NonZeroU64::new(n).ok_or_else(|| "zero identity".into())
}

fn field<T: core::str::FromStr>(input: &str, name: &str) -> Result<T, String> {
    input
        .split_whitespace()
        .find_map(|part| part.strip_prefix(name))
        .ok_or_else(|| format!("missing {name}: {input}"))?
        .parse()
        .map_err(|_| format!("invalid {name}: {input}"))
}

fn trace_time(prefix: &str) -> Result<u64, String> {
    let time = prefix.split_whitespace().next_back().ok_or("time")?;
    let (seconds, micros) = time.split_once('.').ok_or("fraction")?;
    if micros.len() != 6 {
        return Err("expected trace microseconds".into());
    }
    let seconds: u64 = check(seconds.parse())?;
    let micros: u64 = check(micros.parse())?;
    seconds
        .checked_mul(1_000_000)
        .and_then(|value| value.checked_add(micros))
        .ok_or_else(|| "timestamp overflow".into())
}

#[derive(Debug)]
struct Header {
    context: Context,
    time: u64,
    seq: u8,
    option: u8,
    extended: u8,
    length: u16,
}

impl Header {
    fn parse(event: TraceEvent<'_>, input: &str) -> Result<Self, String> {
        Ok(Self {
            context: event.context(),
            time: event.time,
            seq: field(input, "seq=")?,
            option: field(input, "option=")?,
            extended: field(input, "ext_eid=")?,
            length: field(input, "length=")?,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct Observation {
    report: Report,
    receipt_us: u64,
    handler_us: u64,
}

#[derive(Clone, Copy, Debug)]
struct ScanPair {
    mcu: u64,
    api: u64,
    tlv: u64,
}

#[derive(Debug)]
struct Trial {
    registry: Registry,
    owner: Owner,
    ingress: Sequencer,
    pending_absence: Option<(Header, Origin)>,
    pending_scan: Option<u64>,
    pending_scan_tlv: Option<(u64, Context)>,
    request: Option<u64>,
    observations: Vec<Observation>,
    scans: Vec<ScanPair>,
    aborted: usize,
}

impl Trial {
    fn new(index: u64) -> Result<Self, String> {
        let epoch = Epoch {
            device: number(index)?,
            generation: NonZeroU64::MIN,
        };
        let registry = Registry::new(epoch);
        let owner = Owner::new(epoch, clock()?);
        let ingress = Sequencer::new(epoch, clock()?);
        // The trace establishes firmware BSS indices, not negotiated link
        // identities or station lifetimes. Replay exclusively as raw evidence.
        Ok(Self {
            registry,
            owner,
            ingress,
            pending_absence: None,
            pending_scan: None,
            pending_scan_tlv: None,
            request: None,
            observations: Vec::new(),
            scans: Vec::new(),
            aborted: 0,
        })
    }

    fn header(&mut self, event: TraceEvent<'_>, input: &str) -> Result<(), String> {
        // The old trace does not establish a physical RX ring; the replay-only
        // placeholder below is not a measurement of ring provenance.
        let received = check(self.ingress.stamp(RingKind::RxMcu, event.time))?;
        match field::<u8>(input, "eid=")? {
            41 => {
                let header = Header::parse(event, input)?;
                if header.length != 56 || self.pending_absence.replace((header, received)).is_some()
                {
                    return Err("unmatched or unexpected CNM header".into());
                }
            }
            14 => {
                if self.request.is_none() || self.pending_scan.replace(event.time).is_some() {
                    return Err("unmatched raw scan receipt".into());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn absence(&mut self, event: TraceEvent<'_>, input: &str) -> Result<(), String> {
        let (header, received) = self
            .pending_absence
            .take()
            .ok_or("no original CNM header")?;
        let time = event.time;
        if !event.matches(&header.context) || time < header.time || time - header.time >= 1000 {
            return Err("CNM header/handler not paired in original task and CPU".into());
        }
        let bss = field(input, "bss=")?;
        let tag: u16 = field(input, "tag=")?;
        let length: u16 = field(input, "len=")?;
        let flag = field(input, "absent=")?;
        let quota = field(input, "quota=")?;
        let [tag_low, tag_high] = tag.to_le_bytes();
        let [len_low, len_high] = length.to_le_bytes();
        // Reconstruct only fields actually logged. Opaque bytes are placeholders
        // and no result depends on their values.
        let payload = [
            bss, 0, 0, 0, tag_low, tag_high, len_low, len_high, flag, quota, 0, 0,
        ];
        let mut packet = [0; wireless_mt7925::mcu::RX_HEADER_LEN + 12];
        packet[36] = cnm_residency::EVENT;
        packet[37] = header.seq;
        packet[38] = header.option;
        packet[40] = header.extended;
        packet[wireless_mt7925::mcu::RX_HEADER_LEN..].copy_from_slice(&payload);
        let received = Received {
            origin: received,
            len: packet.len(),
        };
        let mut session = Session::new(self.registry.epoch());
        let Routed::Event(observation) = check(received.route(&mut session, &packet))? else {
            return Err("unmatched reconstructed event".into());
        };
        if check(self.owner.ingest(&self.registry, observation))? != Ingest::Unbound {
            return Err("unexpected attributed or duplicate trace record".into());
        }
        let raw = self
            .owner
            .latest_raw(bss)
            .ok_or("missing raw trace record")?;
        if raw.received() != received.origin {
            return Err("raw trace receipt mismatch".into());
        }
        let report = raw.report();
        if (report.bss, report.flag, report.quota) != (bss, flag, quota) {
            return Err("decoded trace field mismatch".into());
        }
        self.observations.push(Observation {
            report,
            receipt_us: header.time,
            handler_us: time,
        });
        Ok(())
    }

    fn scan_tlv(&mut self, event: TraceEvent<'_>, input: &str) -> Result<(), String> {
        if field::<u16>(input, "tag=")? == 0
            && (field::<u16>(input, "length=")? != 12
                || field::<u8>(input, "scanning=")? != 1
                || self.request.is_none()
                || self.pending_scan.is_none_or(|raw| raw > event.time)
                || self
                    .pending_scan_tlv
                    .replace((event.time, event.context()))
                    .is_some())
        {
            return Err("scan TLV lacks its original active scan receipt".into());
        }
        Ok(())
    }

    fn scan_complete(&mut self, event: TraceEvent<'_>, input: &str) -> Result<(), String> {
        let time = event.time;
        let request = self.request.take().ok_or("missing scan request")?;
        match field::<u8>(input, "aborted:")? {
            0 => {
                let raw = self.pending_scan.take().ok_or("missing raw EID14")?;
                let (tlv, context) = self
                    .pending_scan_tlv
                    .take()
                    .ok_or("missing active scan TLV")?;
                if !(event.matches(&context) && request < raw && raw <= tlv && tlv <= time)
                    || time - raw >= 500_000
                    || time - tlv >= 1000
                {
                    return Err("unqualified scan correlation".into());
                }
                self.scans.push(ScanPair {
                    mcu: raw,
                    api: time,
                    tlv: tlv,
                });
            }
            1 => {
                self.aborted += 1;
                if self.pending_scan.is_some() || self.pending_scan_tlv.is_some() {
                    return Err("aborted scan has unmatched raw receipt".into());
                }
            }
            _ => return Err("unknown scan completion flag".into()),
        }
        Ok(())
    }

    fn line(&mut self, event: TraceEvent<'_>) -> Result<(), String> {
        let message = event.message;
        if let Some(input) = message.strip_prefix("mt7925_lab_mcu_rx: ") {
            self.header(event, input)?;
        } else if let Some(input) = message.strip_prefix("mt7925_lab_absence: ") {
            self.absence(event, input)?;
        } else if message.starts_with("mt7925_lab_scan_req: ") {
            if self.request.replace(event.time).is_some() {
                return Err("overlapping scan requests".into());
            }
        } else if let Some(input) = message.strip_prefix("mt7925_lab_scan_tlv: ") {
            self.scan_tlv(event, input)?;
        } else if let Some(input) = message.strip_prefix("api_scan_completed: ") {
            self.scan_complete(event, input)?;
        }
        Ok(())
    }
}

#[derive(Default, Debug)]
struct Counts {
    trace_entries: usize,
    trials: usize,
    unfinished_scans: usize,
    max_cnm_pair_us: u64,
    max_scan_tlv_us: u64,
    absent: usize,
    present: usize,
    paired: usize,
    aborted: usize,
    narrow: usize,
    long: usize,
    other: usize,
    narrow_mcu_delay: Vec<u64>,
    narrow_api_delay: Vec<u64>,
    narrow_raw_delay: Vec<u64>,
}

impl Counts {
    fn trial(&mut self, trial: &Trial, trace_entries: usize) -> Result<(), String> {
        if trial.pending_absence.is_some()
            || trial.pending_scan.is_some()
            || trial.pending_scan_tlv.is_some()
        {
            return Err("unpaired raw event at trial boundary".into());
        }
        self.trace_entries = self
            .trace_entries
            .checked_add(trace_entries)
            .ok_or("trace count overflow")?;
        self.trials += 1;
        self.unfinished_scans += usize::from(trial.request.is_some());
        for scan in &trial.scans {
            self.max_scan_tlv_us = self.max_scan_tlv_us.max(scan.api - scan.tlv);
        }
        self.paired += trial.scans.len();
        self.aborted += trial.aborted;
        for event in &trial.observations {
            self.max_cnm_pair_us = self
                .max_cnm_pair_us
                .max(event.handler_us - event.receipt_us);
            match (event.report.flag, event.report.quota) {
                (1, 2) => self.absent += 1,
                (0, 0) => self.present += 1,
                _ => return Err("unexpected trace signature".into()),
            }
        }
        for window in trial.observations.windows(4) {
            let [first, second, third, fourth] = window else {
                continue;
            };
            let signature = [first, second, third, fourth]
                .map(|entry| (entry.report.bss, entry.report.flag, entry.report.quota));
            if signature != [(0, 1, 2), (1, 0, 0), (1, 1, 2), (0, 0, 0)] {
                continue;
            }
            let duration = fourth
                .handler_us
                .checked_sub(first.handler_us)
                .ok_or("nonmonotonic trace")?;
            let scan = trial
                .scans
                .iter()
                .rev()
                .find(|scan| scan.api <= first.handler_us)
                .ok_or("motif without prior scan")?;
            if (600_000..=620_000).contains(&duration) {
                self.narrow += 1;
                self.narrow_mcu_delay.push(first.handler_us - scan.mcu);
                self.narrow_api_delay.push(first.handler_us - scan.api);
                self.narrow_raw_delay.push(
                    first
                        .receipt_us
                        .checked_sub(scan.mcu)
                        .ok_or("raw receipt precedes scan")?,
                );
            } else if duration > 1_200_000 {
                self.long += 1;
            } else {
                self.other += 1;
            }
        }
        Ok(())
    }

    fn report(mut self) {
        println!(
            "trials={} trace_entries={} unfinished_scans={} max_cnm_pair_us={} max_scan_tlv_callback_us={}",
            self.trials,
            self.trace_entries,
            self.unfinished_scans,
            self.max_cnm_pair_us,
            self.max_scan_tlv_us
        );
        println!(
            "absence={} presence={} scan_pairs={} aborted={} narrow={} long={} other={}",
            self.absent,
            self.present,
            self.paired,
            self.aborted,
            self.narrow,
            self.long,
            self.other
        );
        for (name, values) in [
            ("narrow MCU-to-handler", &mut self.narrow_mcu_delay),
            ("narrow API-to-handler", &mut self.narrow_api_delay),
            ("narrow MCU-to-raw-receipt", &mut self.narrow_raw_delay),
        ] {
            values.sort_unstable();
            if let (Some(first), Some(median), Some(last)) =
                (values.first(), values.get(values.len() / 2), values.last())
            {
                println!("{name}: min/median/max us = {first}/{median}/{last}");
            }
        }
    }
}

fn replay(input: impl BufRead) -> Result<Counts, String> {
    let mut trial = None;
    let mut index = 0;
    let mut counts = Counts::default();
    for line in input.lines() {
        let line = check(line)?;
        if let Some(label) = line.strip_prefix("TRIAL ") {
            if label.is_empty() {
                return Err("empty trial label".into());
            }
            if let Some((old, envelope)) = trial.take() {
                counts.trial(&old, Envelope::finish(envelope)?)?;
            }
            index += 1;
            trial = Some((Trial::new(index)?, Envelope::new()));
        } else {
            let (trial, envelope) = trial.as_mut().ok_or("missing trial boundary")?;
            if let Some(event) = envelope.line(&line)? {
                trial.line(event)?;
            }
        }
    }
    let (trial, envelope) = trial.ok_or("missing original trace capture")?;
    counts.trial(&trial, envelope.finish()?)?;
    Ok(counts)
}

fn main() -> Result<(), String> {
    if std::env::args_os().len() != 1 {
        return Err("usage: cnm_residency_replay < FULL_FRAMED_TRACES".into());
    }
    replay(io::stdin().lock())?.report();
    Ok(())
}

#[cfg(test)]
#[path = "cnm_residency_replay/tests.rs"]
mod tests;
