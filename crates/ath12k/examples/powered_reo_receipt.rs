// SPDX-License-Identifier: GPL-2.0-only
//! Offline correlation of the original powered Wave7 REO diagnostic.
//! No operation here grants admission, changes hardware, or proves a DMA fence.

use std::{
    env,
    fs::File,
    io::{self, Read as _},
    path::Path,
};

#[path = "powered_reo_receipt/capture.rs"]
mod capture;
#[path = "powered_reo_receipt/idle.rs"]
mod idle;
#[cfg(test)]
#[path = "powered_reo_receipt/tests.rs"]
mod tests;
#[path = "powered_reo_receipt/wire.rs"]
mod wire;

use wire::{Binding, Boot, Kind, Observation, Restoration, Result};

const PREFIX: &str = "wireless_ath12k_powered_diagnostic: ";
const BIND: &str = "Wave7 native binding: boot=";
const SELECT: &str = "Wave7 powered diagnostic selected after complete runtime readiness";
const PARK: &str = "ath12k cold-boot epoch retained until full power removal";
const STATUS: &str = "Wave7 REO cache status: boot=";
const MEMBER: &str = "Wave7 powered REO member restored: slot=";
const DONE: &str = "Wave7 powered diagnostic completed; epoch retained until full power removal";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Phase {
    #[default]
    Bind,
    Selected,
    Parked,
    Restored,
    Idle,
    Done,
}

#[derive(Debug, Default)]
struct Receipt {
    phase: Phase,
    bindings: [Option<Binding>; 2],
    commands: [[Option<Observation>; 2]; 2],
    members: [Option<Restoration>; 2],
    first_sequence: Option<u64>,
    sequence: Option<u64>,
    last_time: Option<u64>,
    idle: Option<idle::Trial>,
    idle_result: Option<(idle::Outcome, u32)>,
}

impl Receipt {
    fn binding(&mut self, binding: Binding) -> Result<()> {
        let Binding {
            boot,
            group,
            slot,
            complete,
        } = binding;
        if self.phase != Phase::Bind || slot >= 2 || self.bindings[slot].is_some() {
            return Err("foreign or repeated original binding".into());
        }
        let count = self.bindings.iter().flatten().count();
        if complete != (count == 1)
            || self
                .bindings
                .iter()
                .flatten()
                .any(|b| b.group != group || b.boot.device == boot.device)
        {
            return Err("inconsistent original group inventory".into());
        }
        self.bindings[slot] = Some(binding);
        Ok(())
    }

    fn transition(&mut self, previous: Phase, next: Phase) -> Result<()> {
        if self.phase != previous || self.bindings.iter().any(Option::is_none) {
            return Err(format!(
                "invalid diagnostic transition {:?} -> {next:?}",
                self.phase
            ));
        }
        self.phase = next;
        Ok(())
    }

    fn observation(&mut self, item: Observation) -> Result<()> {
        if self.phase != Phase::Parked {
            return Err("status outside original parked diagnostic".into());
        }
        let slot = self
            .bindings
            .iter()
            .position(|b| b.is_some_and(|b| b.boot == item.command.boot))
            .ok_or("foreign command boot")?;
        let kind = item.command.status.kind;
        let index = kind.index();
        if self.commands[slot][index].is_some() {
            return Err("repeated original command completion".into());
        }
        if self.last_time.is_some_and(|t| t > item.observed) {
            return Err("backwards host monotonic observation".into());
        }
        if kind == Kind::Unblock {
            for member in &self.commands {
                let flush = member[0].ok_or("unblock before both flush completions")?;
                if flush.observed > item.command.attempt.submitted {
                    return Err("unblock published before paired flush completion".into());
                }
            }
        }
        if let Some(peer) = self.commands[1 - slot][index]
            && peer.command.attempt.deadline != item.command.attempt.deadline
        {
            return Err("changed paired command deadline".into());
        }
        self.last_time = Some(item.observed);
        self.commands[slot][index] = Some(item);
        Ok(())
    }

    fn restored(&mut self, slot: usize, restored: Restoration) -> Result<()> {
        if self.phase != Phase::Parked || slot >= 2 || self.members[slot].is_some() {
            return Err("repeated, foreign or premature member restoration".into());
        }
        if self.commands.iter().flatten().any(Option::is_none) {
            return Err("restoration before all paired command observations".into());
        }
        for (index, command) in restored.commands.iter().enumerate() {
            if self.commands[slot][index].is_none_or(|o| o.command != *command) {
                return Err("member restoration differs from original observed status".into());
            }
        }
        self.members[slot] = Some(restored);
        if self.members.iter().all(Option::is_some) {
            self.transition(Phase::Parked, Phase::Restored)?;
        }
        Ok(())
    }

    fn message(&mut self, message: &str) -> Result<()> {
        // Only the distinct diagnostic module's actual messages qualify.
        // Other driver messages cannot supply any receipt.
        let Some(message) = message.strip_prefix(PREFIX) else {
            return Ok(());
        };
        if let Some(body) = message.strip_prefix(BIND) {
            self.binding(wire::binding(body)?)
        } else if let Some(body) = message.strip_prefix(STATUS) {
            self.observation(wire::observation(body)?)
        } else if let Some(body) = message.strip_prefix(MEMBER) {
            let (slot, restored) = wire::member(body)?;
            self.restored(slot, restored)
        } else {
            match message {
                SELECT => self.transition(Phase::Bind, Phase::Selected),
                PARK => self.transition(Phase::Selected, Phase::Parked),
                idle::SELECT => {
                    self.transition(Phase::Restored, Phase::Idle)?;
                    self.idle = Some(idle::Trial::default());
                    Ok(())
                }
                DONE if self.phase == Phase::Idle => {
                    let [Some(a), Some(b)] = self.bindings else {
                        return Err("missing original idle pair".into());
                    };
                    let trial = self.idle.as_ref().ok_or("missing idle trial")?;
                    self.idle_result = Some(trial.check(
                        [a.boot, b.boot],
                        self.last_time.ok_or("missing REO observations")?,
                    )?);
                    self.transition(Phase::Idle, Phase::Done)
                }
                DONE => self.transition(Phase::Restored, Phase::Done),
                _ if idle::belongs(message) => {
                    if self.phase != Phase::Idle {
                        return Err("idle evidence outside selected trial".into());
                    }
                    self.idle
                        .as_mut()
                        .ok_or("missing idle trial")?
                        .record(message)
                }
                _ if message.contains("failed")
                    || message.contains("incomplete")
                    || message.contains(" fault")
                    || message.contains("quarantined")
                    || message.contains("removal prohibited")
                    || message.contains("detach")
                    || message.contains("rejected")
                    // These records are emitted exclusively on the failure path.
                    // A retained successful member does not make the pair valid.
                    || message.starts_with("Wave7 retained paired REO result:")
                    || message.starts_with("Wave7 pre-OFF TQM control mismatch:")
                    || message.starts_with("Wave7 pre-OFF peer endpoint:") =>
                {
                    Err(format!("terminal diagnostic error: {message}"))
                }
                _ => Ok(()),
            }
        }
    }

    fn record(&mut self, line: &str) -> Result<()> {
        // /dev/kmsg records: priority,sequence,microseconds,flags;message.
        // A missing sequence cannot be filled with inferred evidence.
        if line.starts_with(' ') {
            return self
                .sequence
                .map(|_| ())
                .ok_or_else(|| "orphan kmsg dictionary metadata".into());
        }
        let (header, message) = line.split_once(';').ok_or("not a raw kmsg record")?;
        let mut fields = header.split(',');
        let priority: u8 = fields
            .next()
            .ok_or("missing priority")?
            .parse()
            .map_err(|_| "bad priority")?;
        let sequence: u64 = fields
            .next()
            .ok_or("missing sequence")?
            .parse()
            .map_err(|_| "bad sequence")?;
        let _: u64 = fields
            .next()
            .ok_or("missing kmsg time")?
            .parse()
            .map_err(|_| "bad kmsg time")?;
        let flags = fields.next().ok_or("missing flags")?;
        if fields.next().is_some() || !matches!(flags, "-" | "c") {
            return Err("unexpected kmsg record framing".into());
        }
        if self
            .sequence
            .is_some_and(|old| old.checked_add(1) != Some(sequence))
        {
            return Err("missing or reordered kmsg records".into());
        }
        self.first_sequence.get_or_insert(sequence);
        self.sequence = Some(sequence);
        if let Some(body) = message.strip_prefix(PREFIX) {
            // Userspace-written kmsg records are not kernel-origin evidence.
            if flags != "-" || priority >> 3 != 0 {
                return Err("fragmented or non-kernel diagnostic record".into());
            }
            let level = priority & 7;
            let evidence = body.starts_with(BIND)
                || body.starts_with(STATUS)
                || body.starts_with(MEMBER)
                || matches!(body, SELECT | DONE)
                || idle::evidence(body);
            if (evidence && level != 6)
                || (body == PARK && level != 3)
                || (level <= 3 && body != PARK)
            {
                return Err(format!("invalid diagnostic record severity: {message}"));
            }
        }
        self.message(message)
    }
}

fn verify(input: &str) -> Result<Receipt> {
    let mut receipt = Receipt::default();
    for (index, line) in input.lines().enumerate() {
        receipt
            .record(line)
            .map_err(|error| format!("line {}: {error}", index + 1))?;
    }
    if receipt.phase != Phase::Done || receipt.members.iter().any(Option::is_none) {
        return Err("no complete original paired diagnostic".into());
    }
    Ok(receipt)
}

fn boot_id(value: &str) -> Result<&str> {
    let value = value.trim();
    if value.len() != 36
        || !value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || value == "00000000-0000-0000-0000-000000000000"
    {
        return Err("invalid Linux boot UUID".into());
    }
    Ok(value)
}

fn print_command(slot: usize, boot: Boot, item: Observation) {
    let command = item.command;
    let kind = command.status.kind.name();
    println!(
        "slot={slot} boot={boot} kind={kind} number={} submitted_ns={} observed_ns={} deadline_ns={} execution_us={} timestamp={} raw_word=0x{:08x}",
        command.attempt.number,
        command.attempt.submitted,
        item.observed,
        command.attempt.deadline,
        command.status.execution_us,
        command.status.timestamp,
        command.status.word,
    );
}

fn envelope(input: &str) -> Result<(&str, Receipt)> {
    let (start, remaining) = input
        .strip_prefix("boot-start=")
        .and_then(|input| input.split_once('\n'))
        .ok_or("missing capture boot-start")?;
    let (records, end) = remaining
        .strip_suffix('\n')
        .and_then(|input| input.rsplit_once('\n'))
        .ok_or("missing complete capture terminator")?;
    let end = end
        .strip_prefix("boot-end=")
        .ok_or("missing capture boot-end")?;
    let start = boot_id(start)?;
    if start != boot_id(end)? {
        return Err("Linux reboot during capture".into());
    }
    Ok((start, verify(records)?))
}

fn require_profile(receipt: &Receipt, require_idle: bool) -> Result<()> {
    if require_idle && receipt.idle_result.is_none() {
        return Err("missing explicitly required ordinary idle experiment".into());
    }
    Ok(())
}

fn run(path: &Path, require_idle: bool) -> Result<()> {
    // Limit untrusted input to the collector's bound plus its envelope;
    // a missing end marker cannot turn an aborted read into success.
    let mut file = File::open(path)
        .map_err(|e| e.to_string())?
        .take(u64::try_from(capture::MAX_BYTES + 128).map_err(|e| e.to_string())?);
    let mut input = String::new();
    file.read_to_string(&mut input).map_err(|e| e.to_string())?;
    if file.limit() == 0 {
        return Err("capture exceeds size limit".into());
    }
    let (boot, receipt) = envelope(&input)?;
    require_profile(&receipt, require_idle)?;
    let [Some(first), Some(second)] = receipt.members else {
        return Err("no restoration".into());
    };
    let pair = [first, second];
    println!("receipt=wave7-powered-reo-v1");
    println!("linux_boot={boot}");
    println!(
        "group={}",
        receipt.bindings[0].ok_or("missing group")?.group
    );
    println!(
        "kmsg_first_sequence={}",
        receipt.first_sequence.ok_or("missing first sequence")?
    );
    println!(
        "kmsg_last_sequence={}",
        receipt.sequence.ok_or("missing last sequence")?
    );
    for (slot, member) in pair.iter().enumerate() {
        let boot = member.commands[0].boot;
        for command in receipt.commands[slot] {
            print_command(slot, boot, command.ok_or("missing command")?);
        }
        println!(
            "slot={slot} original_block=0x{:08x} reported_restoration=equal",
            member.block
        );
    }
    if let Some((outcome, polls)) = receipt.idle_result {
        println!(
            "idle_outcome={} polls={polls} requests_restored=true",
            outcome.name()
        );
        receipt
            .idle
            .as_ref()
            .ok_or("missing idle evidence")?
            .report()?;
    }
    println!("result=paired-restoration-reported-not-dma-fenced");
    Ok(())
}

fn main() -> Result<()> {
    let mut args = env::args_os().skip(1);
    let usage =
        "usage: powered_reo_receipt capture | verify CAPTURE_FILE | verify-idle CAPTURE_FILE";
    match (args.next(), args.next(), args.next()) {
        (Some(command), None, None) if command == "capture" => {
            capture::snapshot(io::stdout().lock())
        }
        (Some(command), Some(path), None) if command == "verify" => run(Path::new(&path), false),
        (Some(command), Some(path), None) if command == "verify-idle" => {
            run(Path::new(&path), true)
        }
        _ => Err(usage.into()),
    }
}
