// SPDX-License-Identifier: GPL-2.0-only
//! Replay the decoded trace fields and correlate original MCU receipt times.
//! These traces are not full packet captures: reserved bytes and negotiated
//! link identities were not logged, and must not be inferred from this replay.

use std::{
    fs::File,
    io::{BufRead, BufReader},
    num::NonZeroU64,
};
use wireless_mac80211::telemetry::Clock;
use wireless_mt7925::{
    cnm_residency::{self, Link, Owner, Report, Update},
    mcu_rx::{Origin, Sequencer},
    pci::RingKind,
    session::{Epoch, Session},
    station::{Operation, Outcome, Registry},
    transport::{Received, Routed},
};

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

#[derive(Clone, Copy, Debug)]
struct Header {
    time: u64,
    seq: u8,
    option: u8,
    extended: u8,
    length: u16,
}

impl Header {
    fn parse(time: u64, input: &str) -> Result<Self, String> {
        Ok(Self {
            time,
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
    mcu_us: u64,
    api_us: u64,
}

#[derive(Debug)]
struct Trial {
    registry: Registry,
    owner: Owner,
    ingress: Sequencer,
    pending_absence: Option<(Header, Origin)>,
    pending_scan: Option<u64>,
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
        let mut registry = Registry::new(epoch);
        let mut owner = Owner::new(epoch, clock()?);
        let ingress = Sequencer::new(epoch, clock()?);
        // Replay-only identities. The traces establish BSS indices, not
        // actual negotiated link IDs or station lifetimes.
        for bss in 0..2 {
            let station = check(registry.reserve_interface())?;
            let ticket = check(registry.begin(station, Operation::Install))?;
            check(registry.complete(ticket, Outcome::Accepted))?;
            check(registry.activate(station))?;
            check(owner.bind_after_fence(
                &registry,
                station,
                Link {
                    id: None,
                    incarnation: number(bss + 1)?,
                },
                ingress.boundary(),
            ))?;
        }
        Ok(Self {
            registry,
            owner,
            ingress,
            pending_absence: None,
            pending_scan: None,
            request: None,
            observations: Vec::new(),
            scans: Vec::new(),
            aborted: 0,
        })
    }

    fn header(&mut self, time: u64, input: &str) -> Result<(), String> {
        // The old trace does not establish a physical RX ring; the replay-only
        // placeholder below is not a measurement of ring provenance.
        let received = check(self.ingress.stamp(RingKind::RxMcu, time))?;
        match field::<u8>(input, "eid=")? {
            41 => {
                let header = Header::parse(time, input)?;
                if header.length != 56 || self.pending_absence.replace((header, received)).is_some()
                {
                    return Err("unmatched or unexpected CNM header".into());
                }
            }
            14 => {
                if self.pending_scan.replace(time).is_some() {
                    return Err("unmatched raw scan receipt".into());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn absence(&mut self, time: u64, input: &str) -> Result<(), String> {
        let (header, received) = self
            .pending_absence
            .take()
            .ok_or("no original CNM header")?;
        if time < header.time || time - header.time >= 1000 {
            return Err("CNM header and handler not paired within 1 ms".into());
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
        let receipt = check(self.owner.capture(&self.registry, observation))?
            .ok_or("unattributed trace record")?;
        if check(self.owner.observe(&self.registry, receipt))? != Update::Observed {
            return Err("unexpected duplicate trace receipt".into());
        }
        let report = receipt.report();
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

    fn scan_complete(&mut self, time: u64, input: &str) -> Result<(), String> {
        match field::<u8>(input, "aborted:")? {
            0 => {
                let request = self.request.take().ok_or("missing scan request")?;
                let raw = self.pending_scan.take().ok_or("missing raw EID14")?;
                if !(request < raw && raw < time && time - raw < 500_000) {
                    return Err("unqualified scan correlation".into());
                }
                self.scans.push(ScanPair {
                    mcu_us: raw,
                    api_us: time,
                });
            }
            1 => {
                self.aborted += 1;
                self.request = None;
                if self.pending_scan.is_some() {
                    return Err("aborted scan has unmatched raw receipt".into());
                }
            }
            _ => return Err("unknown scan completion flag".into()),
        }
        Ok(())
    }

    fn line(&mut self, line: &str) -> Result<(), String> {
        if let Some((prefix, input)) = line.split_once(": mt7925_lab_mcu_rx: ") {
            self.header(trace_time(prefix)?, input)?;
        } else if let Some((prefix, input)) = line.split_once(": mt7925_lab_absence: ") {
            self.absence(trace_time(prefix)?, input)?;
        } else if let Some((prefix, _)) = line.split_once(": mt7925_lab_scan_req: ") {
            self.request = Some(trace_time(prefix)?);
        } else if let Some((prefix, input)) = line.split_once(": api_scan_completed: ") {
            self.scan_complete(trace_time(prefix)?, input)?;
        }
        Ok(())
    }
}

#[derive(Default, Debug)]
struct Counts {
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
    fn trial(&mut self, trial: &Trial) -> Result<(), String> {
        if trial.pending_absence.is_some() || trial.pending_scan.is_some() {
            return Err("unpaired raw event at trial boundary".into());
        }
        self.paired += trial.scans.len();
        self.aborted += trial.aborted;
        for event in &trial.observations {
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
                .find(|scan| scan.api_us <= first.handler_us)
                .ok_or("motif without prior scan")?;
            if (600_000..=620_000).contains(&duration) {
                self.narrow += 1;
                self.narrow_mcu_delay.push(first.handler_us - scan.mcu_us);
                self.narrow_api_delay.push(first.handler_us - scan.api_us);
                self.narrow_raw_delay.push(
                    first
                        .receipt_us
                        .checked_sub(scan.mcu_us)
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

fn main() -> Result<(), String> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or("usage: cnm_residency_replay FILTERED_TRACE")?;
    let file = check(File::open(path))?;
    let mut trial = None;
    let mut index = 0;
    let mut counts = Counts::default();
    for line in BufReader::new(file).lines() {
        let line = check(line)?;
        if line.starts_with("TRIAL ") {
            if let Some(old) = trial.take() {
                counts.trial(&old)?;
            }
            index += 1;
            trial = Some(Trial::new(index)?);
        } else {
            trial
                .as_mut()
                .ok_or("missing trial boundary")?
                .line(&line)?;
        }
    }
    if let Some(old) = trial {
        counts.trial(&old)?;
    }
    counts.report();
    Ok(())
}
