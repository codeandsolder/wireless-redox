// SPDX-License-Identifier: GPL-2.0-only
//! Replay complete original trace captures and correlate original MCU receipt times.
//! These traces are not full packet captures: reserved bytes and negotiated
//! link identities were not logged, and must not be inferred from this replay.

use std::{
    collections::BTreeMap,
    io::{self, BufRead},
};
use wireless_mt7925::cnm_residency::{self, Report};

#[path = "cnm_residency_replay/trace.rs"]
mod trace;

use trace::{Context, Envelope, Event as TraceEvent};

fn check<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|error| format!("{error:?}"))
}

fn field<T: core::str::FromStr>(input: &str, name: &str) -> Result<T, String> {
    let mut fields = input
        .split_whitespace()
        .filter_map(|part| part.strip_prefix(name));
    let value = fields
        .next()
        .ok_or_else(|| format!("missing {name}: {input}"))?;
    if fields.next().is_some() {
        return Err(format!("duplicate {name}: {input}"));
    }
    value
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
    time: u64,
    seq: u8,
    option: u8,
    extended: u8,
    length: u16,
}

impl Header {
    fn parse(event: TraceEvent<'_>, input: &str) -> Result<Self, String> {
        Ok(Self {
            time: event.time,
            seq: field(input, "seq=")?,
            option: field(input, "option=")?,
            extended: field(input, "ext_eid=")?,
            length: field(input, "length=")?,
        })
    }
    const fn unsolicited(&self) -> bool {
        self.seq == 0 && self.option == 6 && self.extended == 0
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
struct ScanTail {
    pair: ScanPair,
    context: Context,
    remaining: usize,
    next_tag: u16,
}

#[derive(Clone, Copy, Debug)]
struct DriverScan {
    time: u64,
    cpu: u16,
}

#[derive(Default, Debug)]
struct Trial {
    // These laboratory tracepoints omit a device identifier from the raw
    // MCU records and scan TLVs. Require one corroborated trace PHY label
    // per capture; it is not a physical device or lifetime identity.
    phy: Option<Box<str>>,
    driver_scans: BTreeMap<Box<str>, DriverScan>,
    scan_request_migrations: usize,
    max_driver_request_us: u64,
    pending_absence: BTreeMap<Context, Header>,
    pending_scan: Option<Header>,
    pending_scan_tlv: Option<(u64, Context)>,
    scan_tail: Option<ScanTail>,
    request: Option<u64>,
    observations: Vec<Observation>,
    scans: Vec<ScanPair>,
    aborted: usize,
}

impl Trial {
    fn observe_phy(&mut self, phy: &str) -> Result<(), String> {
        if phy.is_empty() || self.phy.as_deref().is_some_and(|prior| prior != phy) {
            return Err("mixed or missing trace PHY labels".into());
        }
        if self.phy.is_none() {
            self.phy = Some(phy.into());
        }
        Ok(())
    }

    fn driver_scan(&mut self, event: TraceEvent<'_>, input: &str) -> Result<(), String> {
        self.observe_phy(
            input
                .split_whitespace()
                .next()
                .ok_or("missing driver PHY")?,
        )?;
        if self
            .driver_scans
            .insert(
                event.actor.into(),
                DriverScan {
                    time: event.time,
                    cpu: event.cpu,
                },
            )
            .is_some()
        {
            return Err("ambiguous original driver scan request".into());
        }
        Ok(())
    }

    fn scan_request(&mut self, event: TraceEvent<'_>) -> Result<(), String> {
        // Unlike a synchronous NAPI handler, the sleepable scan request
        // can migrate between CPUs. Retain the original task identity and
        // require an unambiguous earlier driver entry.
        let entry = self
            .driver_scans
            .remove(event.actor)
            .ok_or("scan request has no original driver entry in this task")?;
        let elapsed = event
            .time
            .checked_sub(entry.time)
            .ok_or("driver scan request time regressed")?;
        let migrated = entry.cpu != event.cpu;
        if (migrated && elapsed == 0) || self.request.replace(event.time).is_some() {
            return Err("ambiguous or overlapping scan requests".into());
        }
        self.scan_request_migrations += usize::from(migrated);
        self.max_driver_request_us = self.max_driver_request_us.max(elapsed);
        Ok(())
    }

    fn header(&mut self, event: TraceEvent<'_>, input: &str) -> Result<(), String> {
        let eid = field::<u8>(input, "eid=")?;
        if matches!(eid, 14 | 41) {
            self.observe_phy(event.napi_phy()?)?;
        }
        match eid {
            41 => {
                let header = Header::parse(event, input)?;
                if header.length != 56
                    || !header.unsolicited()
                    || self
                        .pending_absence
                        .insert(event.context(), header)
                        .is_some()
                {
                    return Err("unmatched or unexpected CNM header".into());
                }
            }
            14 => {
                let header = Header::parse(event, input)?;
                if !header.unsolicited()
                    || usize::from(header.length)
                        < wireless_mt7925::mcu::RX_HEADER_LEN + 4 + 12 + 8 + 8
                    || self.request.is_none_or(|request| request >= event.time)
                    || self.pending_scan.replace(header).is_some()
                {
                    return Err("unmatched or unexpected raw scan receipt".into());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn absence(&mut self, event: TraceEvent<'_>, input: &str) -> Result<(), String> {
        let header = self
            .pending_absence
            .remove(&event.context())
            .ok_or("no original CNM header in this task and CPU")?;
        let time = event.time;
        if time < header.time || time - header.time >= 1000 {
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
        // A trace is not a physical RX receipt. Exercise only the pure
        // decoder; do not manufacture an epoch, station or ring identity.
        let report = check(cnm_residency::decode_payload(&payload))?
            .ok_or("missing reconstructed CNM record")?;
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
        let tag = field::<u16>(input, "tag=")?;
        let length = field::<u16>(input, "length=")?;
        let scanning = field::<u8>(input, "scanning=")?;
        if let Some(tail) = self.scan_tail.as_mut() {
            if !event.matches(&tail.context)
                || event.time < tail.pair.api
                || scanning != 0
                || tag != tail.next_tag
                || (tag == 1 && length != 8)
                || (tag == 2 && (length < 8 || !(length - 8).is_multiple_of(8)))
            {
                return Err("scan suffix lacks original geometry or execution context".into());
            }
            tail.remaining = tail
                .remaining
                .checked_sub(usize::from(length))
                .ok_or("scan TLV exceeds raw extent")?;
            if tag == 2 {
                if tail.remaining != 0 {
                    return Err("scan TLVs do not cover original raw extent".into());
                }
                self.scans
                    .push(self.scan_tail.take().ok_or("missing scan suffix")?.pair);
            } else {
                tail.next_tag = 2;
            }
        } else if tag != 0
            || length != 12
            || scanning != 1
            || self.request.is_none()
            || self
                .pending_scan
                .as_ref()
                .is_none_or(|raw| raw.time > event.time)
            || self
                .pending_scan_tlv
                .replace((event.time, event.context()))
                .is_some()
        {
            return Err("scan TLV lacks its original active scan receipt".into());
        }
        Ok(())
    }

    fn scan_complete(&mut self, event: TraceEvent<'_>, input: &str) -> Result<(), String> {
        self.observe_phy(
            input
                .split_whitespace()
                .next()
                .ok_or("missing callback PHY")?,
        )?;
        let time = event.time;
        let request = self.request.take().ok_or("missing scan request")?;
        match field::<u8>(input, "aborted:")? {
            0 => {
                let raw = self.pending_scan.take().ok_or("missing raw EID14")?;
                let (tlv, context) = self
                    .pending_scan_tlv
                    .take()
                    .ok_or("missing active scan TLV")?;
                if !(event.matches(&context)
                    && request < raw.time
                    && raw.time <= tlv
                    && tlv <= time)
                    || time - raw.time >= 500_000
                    || time - tlv >= 1000
                    || self.scan_tail.is_some()
                {
                    return Err("unqualified scan correlation".into());
                }
                // The callback is emitted inside tag zero; only the
                // subsequent two TLV logs establish the complete extent.
                self.scan_tail = Some(ScanTail {
                    pair: ScanPair {
                        mcu: raw.time,
                        api: time,
                        tlv,
                    },
                    context,
                    remaining: usize::from(raw.length)
                        .checked_sub(wireless_mt7925::mcu::RX_HEADER_LEN + 4 + 12)
                        .ok_or("short scan extent")?,
                    next_tag: 1,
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
        } else if let Some(input) = message.strip_prefix("drv_hw_scan: ") {
            self.driver_scan(event, input)?;
        } else if message.starts_with("mt7925_lab_scan_req: ") {
            self.scan_request(event)?;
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
    trace_phys: BTreeMap<Box<str>, usize>,
    scan_request_migrations: usize,
    max_driver_request_us: u64,
    max_cnm_pair_us: u64,
    max_scan_tlv_us: u64,
    absent: usize,
    present: usize,
    unknown: usize,
    signatures: BTreeMap<(u8, u8, u8), usize>,
    paired: usize,
    aborted: usize,
    narrow: usize,
    narrow_unmatched: usize,
    long: usize,
    other: usize,
    narrow_mcu_delay: Vec<u64>,
    narrow_api_delay: Vec<u64>,
    narrow_raw_delay: Vec<u64>,
}

impl Counts {
    fn trial(&mut self, trial: &Trial, trace_entries: usize) -> Result<(), String> {
        if !trial.pending_absence.is_empty()
            || !trial.driver_scans.is_empty()
            || trial.pending_scan.is_some()
            || trial.pending_scan_tlv.is_some()
            || trial.scan_tail.is_some()
        {
            return Err("unpaired raw event at trial boundary".into());
        }
        self.trace_entries = self
            .trace_entries
            .checked_add(trace_entries)
            .ok_or("trace count overflow")?;
        self.trials += 1;
        if let Some(phy) = &trial.phy {
            *self.trace_phys.entry(phy.clone()).or_default() += 1;
        }
        self.scan_request_migrations += trial.scan_request_migrations;
        self.max_driver_request_us = self.max_driver_request_us.max(trial.max_driver_request_us);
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
            let report = event.report;
            *self
                .signatures
                .entry((report.bss, report.flag, report.quota))
                .or_default() += 1;
            match report.absence() {
                cnm_residency::Absence::Absent => self.absent += 1,
                cnm_residency::Absence::Present => self.present += 1,
                cnm_residency::Absence::Unknown(_) => self.unknown += 1,
            }
        }
        // Original receive ordering, not callback execution order. With
        // microsecond timestamps, equal-time receipts on distinct contexts
        // cannot establish a unique order; do not score such motifs.
        let mut observations: Vec<_> = trial.observations.iter().collect();
        observations.sort_by_key(|event| event.receipt_us);
        for (index, window) in observations.windows(4).enumerate() {
            let [first, second, third, fourth] = window else {
                continue;
            };
            let ordered = first.receipt_us < second.receipt_us
                && second.receipt_us < third.receipt_us
                && third.receipt_us < fourth.receipt_us
                && (index == 0 || observations[index - 1].receipt_us < first.receipt_us)
                && observations
                    .get(index + 4)
                    .is_none_or(|next| fourth.receipt_us < next.receipt_us);
            if !ordered {
                continue;
            }
            let signature = [first, second, third, fourth]
                .map(|entry| (entry.report.bss, entry.report.flag, entry.report.quota));
            if signature != [(0, 1, 2), (1, 0, 0), (1, 1, 2), (0, 0, 0)] {
                continue;
            }
            let duration = fourth.receipt_us - first.receipt_us;
            if (600_000..=620_000).contains(&duration) {
                self.narrow += 1;
                // The latest independently correlated scan callback must
                // precede the original raw CNM receipt, not its later handler.
                if let Some(scan) = trial
                    .scans
                    .iter()
                    .filter(|scan| scan.api < first.receipt_us)
                    .max_by_key(|scan| scan.api)
                {
                    self.narrow_mcu_delay.push(first.handler_us - scan.mcu);
                    self.narrow_api_delay.push(first.handler_us - scan.api);
                    self.narrow_raw_delay.push(first.receipt_us - scan.mcu);
                } else {
                    self.narrow_unmatched += 1;
                }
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
        println!(
            "scan_request_cpu_migrations={} max_driver_request_us={}",
            self.scan_request_migrations, self.max_driver_request_us
        );
        for (phy, trials) in self.trace_phys {
            println!("trace PHY={phy} trials={trials}");
        }
        println!(
            "unknown_absence_flags={} narrow_without_prior_scan={}",
            self.unknown, self.narrow_unmatched
        );
        for ((bss, flag, quota), count) in self.signatures {
            println!("raw bss={bss} flag={flag} quota={quota} count={count}");
        }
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
            trial = Some((Trial::default(), Envelope::new()));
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
