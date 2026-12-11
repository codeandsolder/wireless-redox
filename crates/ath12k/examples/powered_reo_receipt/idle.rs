// SPDX-License-Identifier: GPL-2.0-only
//! Correlate the retained ordinary idle experiment with the original REO pair.
//! Reuse the actual decoded register semantics; do not infer a DMA fence.
use super::wire::{Boot, Cursor, Result};
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::{
        idle_trial::{BlockTimed, Sample, Timed, Transition, Words},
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

#[derive(Debug, Default)]
struct Member {
    counts: Option<(u32, u32)>,
    baseline: Option<Timed>,
    transitions: Vec<Transition>,
    last: Option<Transition>,
    blocks: [Option<Option<BlockTimed>>; 2],
    restored: Option<Timed>,
}

#[derive(Debug, Default)]
pub struct Trial {
    summary: Option<(Outcome, u32, u64)>,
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
        (0xa400cc, before.request),
        (0xa400d0, before.request_override),
        (0xa400d4, before.fsm),
        (0xa400e0, before.response_override),
        (0xa400d8, signals),
        (0xa3a058 + shift, reo_idle),
        (0xa3a0a0 + shift, state0),
        (0xa3a0a4 + shift, state1),
        (0xa3e05c + shift, tqm_control),
        (0xa3e074 + shift, tqm_sources),
        (0xa3e0a0 + shift, tqm_sequence),
        (0xa3405c, wbm_status),
        (0xa34070, wbm_sequence),
        (0xa400cc, after.request),
        (0xa400d0, after.request_override),
        (0xa400d4, after.fsm),
        (0xa400e0, after.response_override),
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
        let [Some(first), Some(last)] = self.blocks else {
            return Err("missing block snapshot records".into());
        };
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
                        || item.sample.signals & !0x1f != 0
                        || item.sample.reo_status().is_none()
                        || item.sample.wbm_status().is_none()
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

fn check_block_pair(
    snapshots: [[Option<BlockTimed>; 2]; 2],
    first_held: [Transition; 2],
    last_held: [Transition; 2],
    polls: u32,
    deadline: u64,
    restore_begin: u64,
) -> Result<()> {
    for index in 0..2 {
        let [left, right] = [snapshots[0][index], snapshots[1][index]];
        if let Some(right) = right {
            let left = left.ok_or("right block snapshot without original left")?;
            if left.poll < right.poll || (left.poll == right.poll && left.end_ns > right.begin_ns) {
                return Err("invalid original paired block read order".into());
            }
        }
        for item in [left, right].into_iter().flatten() {
            if item.begin_ns < first_held[1].end_ns
                || item.end_ns > restore_begin
                || (item.poll == polls && item.begin_ns < last_held[1].end_ns)
                || (item.end_ns >= deadline && item.poll != polls)
            {
                return Err("block snapshot outside original held poll".into());
            }
        }
    }
    // A read that crosses the deadline is the final extra read. No peer
    // or subsequent sample may begin after that observation.
    if let Some(left) = snapshots[0][1]
        && left.end_ns >= deadline
        && snapshots[1][1].is_some_and(|right| right.poll >= left.poll)
    {
        return Err("additional block read after deadline".into());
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
        let polls = c.field(" deadline_ns=")?;
        let deadline = c.field(" failure=")?;
        c.literal("None")?;
        c.finish()?;
        if polls > 2000 || (outcome == Outcome::Indicated && polls == 0) {
            return Err("invalid idle poll count".into());
        }
        self.summary = Some((outcome, polls, deadline));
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
            (BLOCK_FIRST, 3),
            (BLOCK_LAST, 4),
            (RESTORE, 5),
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
                    3 if member.last.is_some() && member.blocks[0].is_none() => {
                        member.blocks[0] = Some(block_timed(&mut c)?);
                    }
                    4 if member.blocks[0].is_some() && member.blocks[1].is_none() => {
                        member.blocks[1] = Some(block_timed(&mut c)?);
                    }
                    5 if member.blocks[1].is_some() => member.restored = Some(timed(&mut c)?),
                    _ => return Err("repeated or misordered idle member evidence".into()),
                }
                return c.finish();
            }
        }
        Err("unrecognized or failed ordinary idle record".into())
    }

    pub fn report(&self) -> Result<()> {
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
            for (name, item) in ["first-blocks", "last-blocks"]
                .into_iter()
                .zip(member.blocks)
            {
                match item.ok_or("missing block snapshot")? {
                    Some(item) => print_blocks(slot, name, item),
                    None => println!("idle_slot={slot} observation={name} absent=true"),
                }
            }
        }
        Ok(())
    }

    pub fn check(&self, owners: [Boot; 2], after_reo: u64) -> Result<(Outcome, u32)> {
        let (outcome, polls, deadline) = self.summary.ok_or("missing idle summary")?;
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
            || (outcome == Outcome::Indicated
                && !(indicated(last0.words) && indicated(last1.words) && last1.end_ns < deadline))
        {
            return Err("inconsistent paired idle chronology or outcome".into());
        }
        check_block_pair(
            [
                self.members[0].check_blocks(0, polls, deadline)?,
                self.members[1].check_blocks(1, polls, deadline)?,
            ],
            [first0, first1],
            [last0, last1],
            polls,
            deadline,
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

fn print_blocks(slot: usize, kind: &str, item: BlockTimed) {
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
}
