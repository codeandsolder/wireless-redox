// SPDX-License-Identifier: GPL-2.0-only
//! Validate original ftrace envelopes and execution contexts before replay.

use std::collections::BTreeMap;

use super::{check, trace_time};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Context {
    actor: Box<str>,
    cpu: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct Event<'a> {
    pub actor: &'a str,
    pub cpu: u16,
    pub time: u64,
    pub message: &'a str,
}

impl<'a> Event<'a> {
    fn parse(line: &'a str) -> Result<Self, String> {
        let (prefix, message) = line.split_once(": ").ok_or("missing trace timestamp")?;
        let (actor, cpu) = prefix.rsplit_once(" [").ok_or("missing trace CPU")?;
        let (cpu, _) = cpu.split_once(']').ok_or("invalid trace CPU")?;
        let actor = actor.trim();
        if actor.is_empty() || message.is_empty() {
            return Err("missing trace task or message".into());
        }
        Ok(Self {
            actor,
            cpu: check(cpu.parse())?,
            time: trace_time(prefix)?,
            message,
        })
    }

    /// Original threaded NAPI actor has the wiphy label followed by the
    /// NAPI index and ftrace's task PID (e.g. napi/phy1-0-1167). This is
    /// corroborating trace provenance, not a hardware identity.
    pub fn napi_phy(self) -> Result<&'a str, String> {
        let (thread, pid) = self.actor.rsplit_once('-').ok_or("missing NAPI PID")?;
        let (label, queue) = thread.rsplit_once('-').ok_or("missing NAPI index")?;
        let phy = label
            .strip_prefix("napi/")
            .filter(|label| !label.is_empty())
            .ok_or("raw receipt has no named NAPI PHY")?;
        if check(pid.parse::<u32>())? == 0 {
            return Err("invalid NAPI PID".into());
        }
        check(queue.parse::<u32>())?;
        Ok(phy)
    }

    pub fn context(self) -> Context {
        Context {
            actor: self.actor.into(),
            cpu: self.cpu,
        }
    }

    pub fn matches(self, context: &Context) -> bool {
        self.cpu == context.cpu && self.actor == &*context.actor
    }
}

#[derive(Default, Debug)]
struct Cpu {
    entries: Option<usize>,
    loss_fields: u8,
    observed: usize,
    last_time: Option<u64>,
}

impl Cpu {
    fn field(&mut self, line: &str) -> Result<(), String> {
        let (name, value) = line.split_once(':').ok_or("invalid CPU stats field")?;
        let value = value.trim();
        let mask = match name {
            "entries" => {
                if self.entries.replace(check(value.parse())?).is_some() {
                    return Err("duplicate CPU entry count".into());
                }
                return Ok(());
            }
            "overrun" => 1,
            "commit overrun" => 2,
            "dropped events" => 4,
            "read events" => 8,
            _ => return Ok(()),
        };
        if self.loss_fields & mask != 0 || check(value.parse::<u64>())? != 0 {
            return Err("duplicate or nonzero CPU loss/read counter".into());
        }
        self.loss_fields |= mask;
        Ok(())
    }

    fn validate(&self) -> Result<usize, String> {
        if self.loss_fields != 15 {
            return Err("missing CPU loss/read counters".into());
        }
        self.entries.ok_or_else(|| "missing CPU entry count".into())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    Boot,
    Clock,
    Preamble,
    Stats,
    Data,
    End,
    Complete,
}

#[derive(Debug)]
pub struct Envelope {
    stage: Stage,
    candidates: BTreeMap<Box<str>, bool>,
    candidate_boot: Option<Box<str>>,
    cpus: BTreeMap<u16, Cpu>,
    current_cpu: Option<u16>,
    header_count: Option<usize>,
    rows: usize,
}

impl Envelope {
    pub const fn new() -> Self {
        Self {
            stage: Stage::Boot,
            candidates: BTreeMap::new(),
            candidate_boot: None,
            cpus: BTreeMap::new(),
            current_cpu: None,
            header_count: None,
            rows: 0,
        }
    }

    fn provenance(&mut self, line: &str) -> Result<(), String> {
        fn hex(value: &str, len: usize) -> bool {
            value.len() == len && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        }
        let mut fields = line.split_ascii_whitespace();
        let kind = fields.next().ok_or("missing provenance record")?;
        if self.candidate_boot.is_some() {
            return Err("provenance after candidate verification".into());
        }
        if kind == "QUOTA_CANDIDATE_PASS" {
            let boot = fields
                .next()
                .and_then(|field| field.strip_prefix("boot="))
                .filter(|boot| !boot.is_empty())
                .ok_or("missing candidate boot identity")?;
            if self.candidates.is_empty()
                || self.candidates.values().any(|seen| !seen)
                || fields.next().is_some()
            {
                return Err("incomplete candidate provenance".into());
            }
            self.candidate_boot = Some(boot.into());
            return Ok(());
        }
        if kind == "candidate" {
            let module = fields.next().ok_or("missing candidate module")?;
            let digest = fields
                .next()
                .and_then(|field| field.strip_prefix("sha256="))
                .ok_or("missing candidate digest")?;
            if !hex(digest, 64)
                || fields.next().is_some()
                || self.candidates.insert(module.into(), false).is_some()
            {
                return Err("invalid or duplicate candidate digest".into());
            }
            return Ok(());
        }
        let version = fields
            .next()
            .and_then(|field| field.strip_prefix("srcversion="))
            .ok_or("missing original boot identity")?;
        let build = fields
            .next()
            .and_then(|field| field.strip_prefix("build_id="))
            .ok_or("missing candidate build identity")?;
        let seen = self
            .candidates
            .get_mut(kind)
            .ok_or("unknown candidate module")?;
        if *seen
            || !(hex(version, 23) || hex(version, 24))
            || !hex(build, 40)
            || fields.next().is_some()
        {
            return Err("invalid or duplicate candidate identity".into());
        }
        *seen = true;
        Ok(())
    }

    fn stats(&mut self, line: &str) -> Result<(), String> {
        if let Some((_, suffix)) = line.rsplit_once("/per_cpu/cpu") {
            let number = suffix
                .strip_suffix("/stats")
                .ok_or("invalid CPU stats path")?;
            let cpu = check(number.parse())?;
            if self.cpus.insert(cpu, Cpu::default()).is_some() {
                return Err("duplicate CPU stats block".into());
            }
            self.current_cpu = Some(cpu);
        } else {
            let cpu = self.current_cpu.ok_or("stats before CPU identity")?;
            self.cpus
                .get_mut(&cpu)
                .ok_or("missing CPU stats block")?
                .field(line)?;
        }
        Ok(())
    }

    fn data_header(&mut self, line: &str) -> Result<(), String> {
        let Some(counts) = line.strip_prefix("# entries-in-buffer/entries-written: ") else {
            return Ok(());
        };
        let (counts, cpus) = counts.split_once("#P:").ok_or("missing trace CPU count")?;
        let (buffered, written) = counts.trim().split_once('/').ok_or("invalid trace count")?;
        let buffered: usize = check(buffered.parse())?;
        let written: usize = check(written.parse())?;
        let cpus: usize = check(cpus.trim().parse())?;
        let expected = self.cpus.values().try_fold(0_usize, |sum, cpu| {
            sum.checked_add(cpu.validate()?)
                .ok_or_else(|| String::from("CPU count overflow"))
        })?;
        if buffered == 0
            || buffered != written
            || buffered != expected
            || cpus != self.cpus.len()
            || self.header_count.replace(buffered).is_some()
        {
            return Err("trace header/count contradicts original CPU stats".into());
        }
        Ok(())
    }

    pub fn line<'a>(&mut self, line: &'a str) -> Result<Option<Event<'a>>, String> {
        let line = line.trim();
        if line.is_empty() {
            return Ok(None);
        }
        match self.stage {
            Stage::Boot => {
                if let Some(boot) = line.strip_prefix("TRACE_BOOT ") {
                    if boot.is_empty()
                        || (!self.candidates.is_empty()
                            && self.candidate_boot.as_deref() != Some(boot))
                    {
                        return Err("missing or inconsistent original boot identity".into());
                    }
                    self.stage = Stage::Clock;
                } else {
                    self.provenance(line)?;
                }
            }
            Stage::Clock => {
                let clock = line
                    .strip_prefix("TRACE_CLOCK ")
                    .ok_or("missing trace clock")?;
                if !clock.split_ascii_whitespace().any(|name| name == "[mono]") {
                    return Err("original trace clock is not monotonic".into());
                }
                self.stage = Stage::Preamble;
            }
            Stage::Preamble => {
                if line == "TRACE_STATS" {
                    self.stage = Stage::Stats;
                } else if line.starts_with("TRACE_BOOT ")
                    || line.starts_with("TRACE_CLOCK ")
                    || matches!(line, "TRACE_DATA" | "TRACE_END")
                {
                    return Err("unexpected trace envelope marker".into());
                }
            }
            Stage::Stats => {
                if line == "TRACE_DATA" {
                    self.stage = Stage::Data;
                } else {
                    self.stats(line)?;
                }
            }
            Stage::Data => {
                if line == "TRACE_END" {
                    self.stage = Stage::End;
                } else if line.starts_with('#') {
                    self.data_header(line)?;
                } else {
                    if self.header_count.is_none() {
                        return Err("trace data before count header".into());
                    }
                    let event = Event::parse(line)?;
                    let cpu = self.cpus.get_mut(&event.cpu).ok_or("unknown trace CPU")?;
                    if cpu.last_time.is_some_and(|previous| event.time < previous) {
                        return Err("original CPU trace clock regressed".into());
                    }
                    cpu.last_time = Some(event.time);
                    cpu.observed = cpu.observed.checked_add(1).ok_or("CPU row overflow")?;
                    self.rows = self.rows.checked_add(1).ok_or("trace row overflow")?;
                    return Ok(Some(event));
                }
            }
            Stage::End => {
                if line != "TRACE_CLEANUP rc=0" {
                    return Err("trace cleanup not verified".into());
                }
                self.stage = Stage::Complete;
            }
            Stage::Complete => return Err("unexpected data after trace cleanup".into()),
        }
        Ok(None)
    }

    pub fn finish(self) -> Result<usize, String> {
        if self.stage != Stage::Complete || self.header_count != Some(self.rows) {
            return Err("incomplete original trace envelope or row count".into());
        }
        for cpu in self.cpus.values() {
            if cpu.observed != cpu.validate()? {
                return Err("observed CPU rows contradict original stats".into());
            }
        }
        Ok(self.rows)
    }
}
