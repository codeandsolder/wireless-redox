// SPDX-License-Identifier: GPL-2.0-only
//! Correlate the retained ordinary idle experiment with the original REO pair.
//! Reuse the actual decoded register semantics; do not infer a DMA fence.
use super::wire::{Boot, Cursor, Result};
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::{
        idle_trial::{BlockCutoff, BlockTimed, Sample, Timed, Transition, Words},
        observation::{BlockIdleObservation, IdleControl, IdleSequencer, WbmIdleStatus},
    },
    srng_hw::Space,
    transport::BootIdentity,
};

pub const SELECT: &str =
    "Wave7 powered ordinary idle diagnostic selected after paired REO restoration";
const SUMMARY: &str = "Wave7 ordinary idle diagnostic: outcome=Some(";
const MEMBER: &str = "Wave7 ordinary idle member: member=";
const BASE: &str = "Wave7 ordinary idle baseline: member=";
const CHANGE: &str = "Wave7 ordinary idle transition: member=";
const LAST: &str = "Wave7 ordinary idle last held: member=";
const FIRST_POLL: &str = "Wave7 ordinary idle first poll: member=";
const BLOCK_FIRST: &str = "Wave7 ordinary idle first blocks: member=";
const BLOCK_LAST: &str = "Wave7 ordinary idle last blocks: member=";
const RESTORE: &str = "Wave7 ordinary idle restored: member=";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Indicated,
    NotIndicated,
}

impl Outcome {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Indicated => "indicated",
            Self::NotIndicated => "not-indicated",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
enum SampleRecord<T> {
    #[default]
    Missing,
    Recorded(Option<T>),
}

impl<T> SampleRecord<T> {
    const fn is_recorded(&self) -> bool {
        matches!(self, Self::Recorded(_))
    }

    fn sample(self) -> Result<Option<T>> {
        match self {
            Self::Missing => Err("missing optional sample record".into()),
            Self::Recorded(sample) => Ok(sample),
        }
    }
}

#[derive(Debug, Default)]
struct Member {
    counts: Option<(u32, u32)>,
    baseline: Option<Timed>,
    transitions: Vec<Transition>,
    last: Option<Transition>,
    first_poll: SampleRecord<Transition>,
    blocks: [SampleRecord<BlockTimed>; 2],
    restored: Option<Timed>,
}

#[derive(Clone, Copy, Debug)]
struct Summary {
    outcome: Outcome,
    polls: u32,
    max_polls: u32,
    deadline: u64,
    cutoff: Option<BlockCutoff>,
}

#[derive(Debug, Default)]
pub struct Trial {
    summary: Option<Summary>,
    members: [Member; 2],
}

pub fn evidence(message: &str) -> bool {
    message == SELECT
        || [
            SUMMARY,
            MEMBER,
            BASE,
            CHANGE,
            LAST,
            FIRST_POLL,
            BLOCK_FIRST,
            BLOCK_LAST,
            RESTORE,
        ]
        .iter()
        .any(|prefix| message.starts_with(prefix))
}

pub fn belongs(message: &str) -> bool {
    message.starts_with("Wave7 ordinary idle ")
        || message.starts_with("Wave7 powered ordinary idle ")
}

const fn boot(value: Boot) -> BootIdentity {
    BootIdentity {
        device: value.device,
        generation: value.generation,
    }
}

fn control(c: &mut Cursor<'_>) -> Result<IdleControl> {
    c.literal("IdleControl { request: ")?;
    Ok(IdleControl {
        request: c.field(", request_override: ")?,
        request_override: c.field(", fsm: ")?,
        fsm: c.field(", response_override: ")?,
        response_override: c.field(" }")?,
    })
}

fn sequencer(c: &mut Cursor<'_>) -> Result<IdleSequencer> {
    c.literal("IdleSequencer { state: ")?;
    Ok(IdleSequencer {
        state: c.field(", interface: ")?,
        interface: c.field(", error: ")?,
        error: c.field(" }")?,
    })
}

// Reconstruct the original read-only Sample through its public reader, so
// the offline checker uses the same register definitions and validation.
fn sample(c: &mut Cursor<'_>) -> Result<Sample> {
    c.literal("Sample { idle: IdleObservation { boot: ")?;
    let owner = boot(c.boot()?);
    c.literal(", rtl: ")?;
    let rtl = c.field(", before: ")?;
    let before = control(c)?;
    c.literal(", signals: ")?;
    let signals = c.field(", nonempty: ")?;
    let nonempty = c.field(", wbm_status: ")?;
    let wbm = c.field(", wbm_sequence: ")?;
    let sequence = c.field(", reo_flush_control: ")?;
    let reo = c.field(", sequencer: ")?;
    let seq = sequencer(c)?;
    c.literal(", after: ")?;
    let after = control(c)?;
    c.literal(" }, wbm_before: ")?;
    let wbm_before = c.field(", wbm_after: ")?;
    let wbm_after = c.field(" }")?;
    let fields = [
        (0x00a3_4000, wbm_before),
        (0x00a4_0014, rtl),
        (0x00a4_00cc, before.request),
        (0x00a4_00d0, before.request_override),
        (0x00a4_00d4, before.fsm),
        (0x00a4_00e0, before.response_override),
        (0x00a4_00d8, signals),
        (0x00a4_00dc, nonempty),
        (0x00a3_405c, wbm),
        (0x00a3_4070, sequence),
        (0x00a3_804c, reo),
        (0x00a4_2004, seq.state),
        (0x00a4_2008, seq.interface),
        (0x00a4_200c, seq.error),
        (0x00a4_00cc, after.request),
        (0x00a4_00d0, after.request_override),
        (0x00a4_00d4, after.fsm),
        (0x00a4_00e0, after.response_override),
        (0x00a3_4000, wbm_after),
    ];
    let mut fields = fields.into_iter();
    let result = Sample::read(owner, |reg| {
        let (offset, value) = fields.next().ok_or("extra register")?;
        if reg.space != Space::Device || reg.offset != offset {
            return Err("unexpected register");
        }
        Ok(value)
    })
    .map_err(|e| format!("invalid idle sample: {e:?}"))?;
    if fields.next().is_some() {
        return Err("incomplete idle register inventory".into());
    }
    Ok(result)
}

fn timed(c: &mut Cursor<'_>) -> Result<Timed> {
    c.literal("Some(Timed { begin_ns: ")?;
    let begin_ns = c.field(", end_ns: ")?;
    let end_ns = c.field(", sample: ")?;
    let sample = sample(c)?;
    c.literal(" })")?;
    if begin_ns > end_ns {
        return Err("reversed idle sample clock".into());
    }
    Ok(Timed {
        begin_ns,
        end_ns,
        sample,
    })
}

fn transition(c: &mut Cursor<'_>) -> Result<Transition> {
    c.literal("Transition { begin_ns: ")?;
    let begin_ns = c.field(", end_ns: ")?;
    let end_ns = c.field(", words: Words { request: ")?;
    let words = Words {
        request: c.field(", state: ")?,
        state: c.field(", interface: ")?,
        interface: c.field(", error: ")?,
        error: c.field(", signals: ")?,
        signals: c.field(", nonempty: ")?,
        nonempty: c.field(", wbm: ")?,
        wbm: c.field(", sequence: ")?,
        sequence: c.field(" } }")?,
    };
    if begin_ns > end_ns {
        return Err("reversed idle transition clock".into());
    }
    Ok(Transition {
        begin_ns,
        end_ns,
        words,
    })
}

fn block_sample(c: &mut Cursor<'_>) -> Result<BlockIdleObservation> {
    c.literal("BlockIdleObservation { boot: ")?;
    let owner = boot(c.boot()?);
    c.literal(", chip: ")?;
    let chip = match c.field::<String>(", before: ")?.as_str() {
        "Ipq5332" => Chip::Ipq5332,
        "Qcn6432" => Chip::Qcn6432,
        _ => return Err("unqualified block register layout".into()),
    };
    let before = control(c)?;
    c.literal(", signals: ")?;
    let signals = c.field(", reo_idle: ")?;
    let reo_idle = c.field(", reo_states: [")?;
    let state0 = c.field(", ")?;
    let state1 = c.field("], tqm_control: ")?;
    let tqm_control = c.field(", tqm_sources: ")?;
    let tqm_sources = c.field(", tqm_sequence: ")?;
    let tqm_sequence = c.field(", wbm_status: ")?;
    let wbm_status = c.field(", wbm_sequence: ")?;
    let wbm_sequence = c.field(", after: ")?;
    let after = control(c)?;
    c.literal(" }")?;
    let shift = if chip == Chip::Ipq5332 { 0 } else { 8 };
    let fields = [
        (0x00a4_00cc, before.request),
        (0x00a4_00d0, before.request_override),
        (0x00a4_00d4, before.fsm),
        (0x00a4_00e0, before.response_override),
        (0x00a4_00d8, signals),
        (0x00a3_a058 + shift, reo_idle),
        (0x00a3_a0a0 + shift, state0),
        (0x00a3_a0a4 + shift, state1),
        (0x00a3_e05c + shift, tqm_control),
        (0x00a3_e074 + shift, tqm_sources),
        (0x00a3_e0a0 + shift, tqm_sequence),
        (0x00a3_405c, wbm_status),
        (0x00a3_4070, wbm_sequence),
        (0x00a4_00cc, after.request),
        (0x00a4_00d0, after.request_override),
        (0x00a4_00d4, after.fsm),
        (0x00a4_00e0, after.response_override),
    ];
    let mut fields = fields.into_iter();
    let result = BlockIdleObservation::read(owner, chip, |reg| {
        let (offset, value) = fields.next().ok_or("extra block register")?;
        if reg.space != Space::Device || reg.offset != offset {
            return Err("unexpected block register");
        }
        Ok(value)
    })
    .map_err(|e| format!("invalid block sample: {e:?}"))?;
    if fields.next().is_some() {
        return Err("incomplete block register inventory".into());
    }
    Ok(result)
}

fn block_timed(c: &mut Cursor<'_>) -> Result<Option<BlockTimed>> {
    if c.0 == "None" {
        c.literal("None")?;
        return Ok(None);
    }
    c.literal("Some(BlockTimed { poll: ")?;
    let poll = c.field(", begin_ns: ")?;
    let begin_ns = c.field(", end_ns: ")?;
    let end_ns = c.field(", sample: ")?;
    let sample = block_sample(c)?;
    c.literal(" })")?;
    if begin_ns > end_ns {
        return Err("reversed block sample clock".into());
    }
    Ok(Some(BlockTimed {
        poll,
        begin_ns,
        end_ns,
        sample,
    }))
}

fn valid(words: Words) -> bool {
    let seq = IdleSequencer {
        state: words.state,
        interface: words.interface,
        error: words.error,
    };
    words.signals & !0x1f == 0
        && seq.main_state().is_some()
        && seq.interface & !0xff_ffff == 0
        && seq.error_flags() == Some(0)
        && WbmIdleStatus::decode(words.wbm, words.sequence).is_some()
        && !matches!(words.nonempty, u32::MAX | 0xdead_c0de)
}

fn indicated(words: Words) -> bool {
    valid(words)
        && words.signals == 0x1f
        && words.nonempty == 0
        && WbmIdleStatus::decode(words.wbm, words.sequence).is_some_and(WbmIdleStatus::complete)
}

impl Member {
    fn check(&self, owner: Boot, expected_samples: u32) -> Result<(Timed, Transition, Timed)> {
        let (samples, changes) = self.counts.ok_or("missing idle member counts")?;
        let baseline = self.baseline.ok_or("missing idle baseline")?;
        let last = self.last.ok_or("missing final held sample")?;
        let restored = self.restored.ok_or("missing final restored sample")?;
        let original = baseline
            .sample
            .baseline()
            .ok_or("invalid original idle configuration")?;
        if original.boot() != boot(owner)
            || !original.matches(restored.sample, false)
            || samples != expected_samples
            || changes == 0
            || changes > samples
            || self.transitions.len() != changes.min(8) as usize
        {
            return Err("invalid original idle member or history counts".into());
        }
        let mut previous = None::<Transition>;
        for item in &self.transitions {
            if item.words.request != original.word(true)
                || !valid(item.words)
                || item.begin_ns < previous.map_or(baseline.end_ns, |p| p.end_ns)
                || previous.is_some_and(|p| p.words == item.words)
            {
                return Err("invalid held idle transition".into());
            }
            previous = Some(*item);
        }
        let previous = previous.ok_or("empty idle history")?;
        let follows_previous = last.begin_ns >= previous.end_ns;
        if !valid(last.words)
            || last.words.request != original.word(true)
            || (last != previous && !follows_previous)
            || (changes <= 8 && last.words != previous.words)
            || (samples == changes && changes <= 8 && last != previous)
            || restored.begin_ns < last.end_ns
        {
            return Err("inconsistent final held/restored idle sample".into());
        }
        Ok((baseline, last, restored))
    }
}

impl Member {
    fn check_blocks(
        &self,
        slot: usize,
        polls: u32,
        deadline: u64,
    ) -> Result<[Option<BlockTimed>; 2]> {
        let [first, last] = self.blocks;
        let (first, last) = (first.sample()?, last.sample()?);
        let baseline = self.baseline.ok_or("missing idle baseline")?;
        let original = baseline
            .sample
            .baseline()
            .ok_or("invalid original idle configuration")?;
        let restored = self.restored.ok_or("missing restoration")?;
        let chip = [Chip::Ipq5332, Chip::Qcn6432][slot];
        match (first, last) {
            (None, None) => (),
            (Some(first), Some(last)) if polls != 0 && first.poll == 1 => {
                if last != first
                    && (last.poll != polls || last.poll <= 1 || first.end_ns > last.begin_ns)
                {
                    return Err("invalid terminal block snapshot chronology".into());
                }
                for item in [first, last] {
                    if item.begin_ns < baseline.end_ns
                        || item.begin_ns >= deadline
                        || item.end_ns > restored.begin_ns
                        || item.sample.chip() != chip
                        || !original.matches_block(item.sample)
                        || !item.sample.valid_status()
                    {
                        return Err("invalid or foreign held block snapshot".into());
                    }
                }
            }
            _ => return Err("inconsistent block snapshot inventory".into()),
        }
        Ok([first, last])
    }
}

fn cutoff(input: &str) -> Result<Option<BlockCutoff>> {
    if input == "None" {
        return Ok(None);
    }
    let mut c = Cursor(input);
    c.literal("Some(BlockCutoff { poll: ")?;
    let poll = c.field(", member: ")?;
    let member = c.field(", observed_ns: ")?;
    let observed_ns = c.field(", after_read: ")?;
    let after_read = c.field(" })")?;
    c.finish()?;
    Ok(Some(BlockCutoff {
        poll,
        member,
        observed_ns,
        after_read,
    }))
}

fn check_capture(
    poll: u32,
    snapshots: [Option<BlockTimed>; 2],
    stop: Option<BlockCutoff>,
    mut after: u64,
    deadline: u64,
) -> Result<()> {
    let count = stop.map_or(2, |stop| stop.member + usize::from(stop.after_read));
    for (slot, item) in snapshots.into_iter().enumerate() {
        if slot >= count {
            if item.is_some() {
                return Err("extra block read after cutoff".into());
            }
            continue;
        }
        let item = item.ok_or("missing scheduled original block read")?;
        if item.poll != poll || item.begin_ns < after || item.begin_ns >= deadline {
            return Err("block snapshot outside original held poll".into());
        }
        let late = stop.is_some_and(|stop| stop.after_read && stop.member == slot);
        if late {
            if stop.is_none_or(|stop| item.end_ns != stop.observed_ns) {
                return Err("late block sample differs from actual cutoff".into());
            }
        } else if item.end_ns >= deadline {
            return Err("unreported block read cutoff".into());
        }
        after = item.end_ns;
    }
    if stop.is_some_and(|stop| !stop.after_read && stop.observed_ns < after) {
        return Err("block cutoff precedes original reads".into());
    }
    Ok(())
}

fn check_first_poll(
    first: [Option<Transition>; 2],
    assertions: [Transition; 2],
    last: [Transition; 2],
    summary: Summary,
) -> Result<Option<[Transition; 2]>> {
    match (summary.polls, first) {
        (0, [None, None]) => Ok(None),
        (polls, [Some(a), Some(b)]) if polls > 0 => {
            if a.begin_ns < assertions[1].end_ns
                || b.begin_ns < a.end_ns
                || [a, b].iter().zip(assertions).any(|(sample, assertion)| {
                    !valid(sample.words) || sample.words.request != assertion.words.request
                })
                || (polls == 1 && [a, b] != last)
                || (polls > 1
                    && (b.end_ns >= summary.deadline
                        || b.end_ns > last[0].begin_ns
                        || (indicated(a.words) && indicated(b.words))))
            {
                return Err("invalid actual first common poll".into());
            }
            Ok(Some([a, b]))
        }
        _ => Err("inconsistent first common poll inventory".into()),
    }
}

fn check_block_pair(
    snapshots: &[[Option<BlockTimed>; 2]; 2],
    first_poll: Option<[Transition; 2]>,
    last_held: [Transition; 2],
    summary: Summary,
    restore_begin: u64,
) -> Result<()> {
    let Summary {
        outcome,
        polls,
        max_polls,
        deadline,
        cutoff,
    } = summary;
    if cutoff.is_some_and(|stop| {
        stop.member >= 2
            || stop.poll != polls
            || stop.observed_ns < deadline
            || stop.observed_ns > restore_begin
    }) {
        return Err("invalid original block cutoff".into());
    }
    let first = snapshots.map(|samples| samples[0]);
    let latest = snapshots.map(|samples| samples[1]);
    let timely = last_held[1].end_ns < deadline;
    let scheduled_first = first_poll.is_some_and(|pair| pair[1].end_ns < deadline);
    let scheduled_last =
        polls > 1 && timely && (outcome == Outcome::Indicated || polls == max_polls);
    if !scheduled_first {
        if snapshots.iter().flatten().any(Option::is_some) || cutoff.is_some() {
            return Err("unscheduled block reads".into());
        }
        return Ok(());
    }
    let after_first = first_poll.ok_or("missing actual first poll")?[1].end_ns;
    check_capture(
        1,
        first,
        cutoff.filter(|s| s.poll == 1),
        after_first,
        deadline,
    )?;
    if polls > 1 && first[1].is_none_or(|item| item.end_ns > last_held[0].begin_ns) {
        return Err("first block pair does not precede final common poll".into());
    }
    if scheduled_last {
        let terminal = latest.map(|sample| sample.filter(|item| item.poll == polls));
        let after_last = first[1].map_or(last_held[1].end_ns, |item| {
            item.end_ns.max(last_held[1].end_ns)
        });
        check_capture(
            polls,
            terminal,
            cutoff.filter(|s| s.poll == polls),
            after_last,
            deadline,
        )?;
        for slot in 0..2 {
            if latest[slot] != terminal[slot].or(first[slot]) {
                return Err("missing or replaced historical block observation".into());
            }
        }
    } else if latest != first || cutoff.is_some_and(|s| s.poll != 1) {
        return Err("unexpected extra block snapshot".into());
    }
    if latest
        .into_iter()
        .flatten()
        .any(|item| item.end_ns > restore_begin)
    {
        return Err("block read after original held phase".into());
    }
    Ok(())
}

impl Trial {
    fn summary(&mut self, body: &str) -> Result<()> {
        if self.summary.is_some() {
            return Err("repeated idle summary".into());
        }
        let mut c = Cursor(body);
        let outcome = match c.field::<String>(") polls=")?.as_str() {
            "Indicated" => Outcome::Indicated,
            "NotIndicated" => Outcome::NotIndicated,
            _ => return Err("unsuccessful idle diagnostic".into()),
        };
        let polls = c.field(" max_polls=")?;
        let max_polls = c.field(" deadline_ns=")?;
        let deadline = c.field(" block_cutoff=")?;
        let cutoff = cutoff(c.field::<String>(" failure=")?.as_str())?;
        c.literal("None")?;
        c.finish()?;
        if max_polls == 0
            || max_polls > 2000
            || polls > max_polls
            || (outcome == Outcome::Indicated && polls == 0)
        {
            return Err("invalid idle poll count".into());
        }
        self.summary = Some(Summary {
            outcome,
            polls,
            max_polls,
            deadline,
            cutoff,
        });
        Ok(())
    }

    pub fn record(&mut self, message: &str) -> Result<()> {
        if let Some(body) = message.strip_prefix(SUMMARY) {
            return self.summary(body);
        }
        if self.summary.is_none() {
            return Err("idle member before summary".into());
        }
        if let Some(body) = message.strip_prefix(MEMBER) {
            let mut c = Cursor(body);
            let slot: usize = c.field(" attempted=")?;
            c.literal("true confirmed=true restore_attempted=true restore_failure=None samples=")?;
            let samples = c.field(" changes=")?;
            let changes = c.0.parse().map_err(|_| "invalid idle changes")?;
            let member = self.members.get_mut(slot).ok_or("foreign idle member")?;
            if member.counts.replace((samples, changes)).is_some() {
                return Err("duplicate idle member".into());
            }
            return Ok(());
        }
        for (prefix, kind) in [
            (BASE, 0),
            (CHANGE, 1),
            (LAST, 2),
            (FIRST_POLL, 3),
            (BLOCK_FIRST, 4),
            (BLOCK_LAST, 5),
            (RESTORE, 6),
        ] {
            if let Some(body) = message.strip_prefix(prefix) {
                let mut c = Cursor(body);
                let slot: usize = c.field(" sample=")?;
                let member = self.members.get_mut(slot).ok_or("foreign idle member")?;
                if member.counts.is_none() || member.restored.is_some() {
                    return Err("misordered idle member record".into());
                }
                match kind {
                    0 if member.baseline.is_none() => member.baseline = Some(timed(&mut c)?),
                    1 if member.baseline.is_some()
                        && member.last.is_none()
                        && member.transitions.len() < 8 =>
                    {
                        member.transitions.push(transition(&mut c)?);
                    }
                    2 if !member.transitions.is_empty() && member.last.is_none() => {
                        c.literal("Some(")?;
                        member.last = Some(transition(&mut c)?);
                        c.literal(")")?;
                    }
                    3 if member.last.is_some() && !member.first_poll.is_recorded() => {
                        let sample = if c.0 == "None" {
                            c.literal("None")?;
                            None
                        } else {
                            c.literal("Some(")?;
                            let sample = transition(&mut c)?;
                            c.literal(")")?;
                            Some(sample)
                        };
                        member.first_poll = SampleRecord::Recorded(sample);
                    }
                    4 if member.first_poll.is_recorded() && !member.blocks[0].is_recorded() => {
                        member.blocks[0] = SampleRecord::Recorded(block_timed(&mut c)?);
                    }
                    5 if member.blocks[0].is_recorded() && !member.blocks[1].is_recorded() => {
                        member.blocks[1] = SampleRecord::Recorded(block_timed(&mut c)?);
                    }
                    6 if member.blocks[1].is_recorded() => member.restored = Some(timed(&mut c)?),
                    _ => return Err("repeated or misordered idle member evidence".into()),
                }
                return c.finish();
            }
        }
        Err("unrecognized or failed ordinary idle record".into())
    }

    pub fn report(&self) -> Result<()> {
        let summary = self.summary.ok_or("missing idle summary")?;
        println!(
            "idle_deadline_ns={} idle_max_polls={} block_cutoff={:?}",
            summary.deadline, summary.max_polls, summary.cutoff
        );
        for (slot, member) in self.members.iter().enumerate() {
            let (samples, changes) = member.counts.ok_or("missing idle counts")?;
            let base = member.baseline.ok_or("missing idle baseline")?;
            let last = member.last.ok_or("missing idle last sample")?;
            let restored = member.restored.ok_or("missing idle restoration")?;
            println!(
                "idle_slot={slot} samples={samples} changes={changes} retained_changes={} request_before=0x{:08x} request_restored=0x{:08x} baseline_ns={}..{} restored_ns={}..{}",
                member.transitions.len(),
                base.sample.idle.before.request,
                restored.sample.idle.before.request,
                base.begin_ns,
                base.end_ns,
                restored.begin_ns,
                restored.end_ns,
            );
            for item in &member.transitions {
                print_words(slot, "transition", *item);
            }
            print_words(slot, "last-held", last);
            if let Some(first) = member.first_poll.sample()? {
                print_words(slot, "first-poll", first);
            }
            for (name, item) in ["first-blocks", "last-blocks"]
                .into_iter()
                .zip(member.blocks)
            {
                match item.sample()? {
                    Some(item) => print_blocks(slot, name, item)?,
                    None => println!("idle_slot={slot} observation={name} absent=true"),
                }
            }
        }
        Ok(())
    }

    pub fn check(&self, owners: [Boot; 2], after_reo: u64) -> Result<(Outcome, u32)> {
        let summary = self.summary.ok_or("missing idle summary")?;
        let Summary {
            outcome,
            polls,
            deadline,
            ..
        } = summary;
        // Member zero has one extra observation during the second assertion.
        let (base0, last0, restore0) = self.members[0].check(owners[0], polls + 2)?;
        let (base1, last1, restore1) = self.members[1].check(owners[1], polls + 1)?;
        let first0 = self.members[0].transitions[0];
        let first1 = self.members[1].transitions[0];
        if base0.begin_ns < after_reo
            || base1.begin_ns < base0.end_ns
            || first0.begin_ns < base1.end_ns
            || first1.begin_ns < first0.end_ns
            || (polls > 0 && (last0.begin_ns < first1.end_ns || last1.begin_ns < last0.end_ns))
            || restore0.begin_ns < last0.end_ns.max(last1.end_ns)
            || restore1.begin_ns < restore0.end_ns
            || base1.end_ns >= deadline
            || ((outcome == Outcome::Indicated)
                != (polls > 0
                    && indicated(last0.words)
                    && indicated(last1.words)
                    && last1.end_ns < deadline))
        {
            return Err("inconsistent paired idle chronology or outcome".into());
        }
        let first_poll = check_first_poll(
            [
                self.members[0].first_poll.sample()?,
                self.members[1].first_poll.sample()?,
            ],
            [first0, first1],
            [last0, last1],
            summary,
        )?;
        check_block_pair(
            &[
                self.members[0].check_blocks(0, polls, deadline)?,
                self.members[1].check_blocks(1, polls, deadline)?,
            ],
            first_poll,
            [last0, last1],
            summary,
            restore0.begin_ns,
        )?;
        Ok((outcome, polls))
    }
}

fn print_words(slot: usize, kind: &str, item: Transition) {
    let words = item.words;
    println!(
        "idle_slot={slot} observation={kind} time_ns={}..{} request=0x{:08x} state=0x{:08x} interface=0x{:08x} error=0x{:08x} signals=0x{:08x} nonempty=0x{:08x} wbm=0x{:08x} sequence=0x{:08x}",
        item.begin_ns,
        item.end_ns,
        words.request,
        words.state,
        words.interface,
        words.error,
        words.signals,
        words.nonempty,
        words.wbm,
        words.sequence,
    );
}

fn print_blocks(slot: usize, kind: &str, item: BlockTimed) -> Result<()> {
    let b = item.sample;
    println!(
        "idle_slot={slot} observation={kind} poll={} time_ns={}..{} chip={:?} request=0x{:08x} signals=0x{:08x} reo_idle=0x{:08x} reo_states=0x{:08x},0x{:08x} tqm_control=0x{:08x} tqm_sources=0x{:08x} tqm_sequence=0x{:08x} wbm=0x{:08x} wbm_sequence=0x{:08x}",
        item.poll,
        item.begin_ns,
        item.end_ns,
        b.chip(),
        b.before.request,
        b.signals,
        b.reo_idle,
        b.reo_states[0],
        b.reo_states[1],
        b.tqm_control,
        b.tqm_sources,
        b.tqm_sequence,
        b.wbm_status,
        b.wbm_sequence,
    );
    let reo = b.reo_status().ok_or("invalid REO status")?;
    let tqm = b.tqm_debug().ok_or("invalid TQM control")?;
    let log = b.tqm_log().ok_or("invalid TQM timer log")?;
    let wbm = b.wbm_status().ok_or("invalid WBM status")?;
    let missing = ["TQM", "WBM", "TCL", "REO", "MXI"]
        .into_iter()
        .enumerate()
        .filter_map(|(bit, name)| (b.signals & (1 << bit) == 0).then_some(name))
        .collect::<Vec<_>>()
        .join(",");
    println!(
        "idle_slot={slot} observation={kind} missing_signals={missing} reo_all_states_idle={} reo_in_idle={} reo_entrance_nonempty={} tqm_debug_request={} tqm_debug_done={} tqm_timer0_raw={} tqm_timer1_raw={} tqm_index={} wbm_fifo_not_idle_mask=0x{:08x} wbm_producers_idle={} wbm_consumers_idle={} wbm_application_idle={} wbm_all_idle={} wbm_in_idle={} wbm_release_nonempty={}",
        reo.all_states_idle,
        reo.in_idle,
        reo.entrance_not_empty,
        tqm.requested,
        tqm.done,
        log.timers[0],
        log.timers[1],
        log.index,
        wbm.fifo_not_idle_mask(),
        wbm.producer_rings_idle(),
        wbm.consumer_rings_idle(),
        wbm.application_idle(),
        wbm.all_idle(),
        wbm.in_idle(),
        wbm.release_ring_not_empty(),
    );
    Ok(())
}
