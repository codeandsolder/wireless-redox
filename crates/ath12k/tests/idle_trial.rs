// SPDX-License-Identifier: GPL-2.0-only

use std::{collections::BTreeMap, num::NonZeroU64};
use wireless_ath12k::{
    ce_hw::Chip,
    dp_hw::{
        idle_trial::{Baseline, Failure, Io, Outcome, Progress, REQUEST, Sample, Session},
        observation::BlockIdleObservation,
    },
    srng_hw::{Register, Space},
    transport::BootIdentity,
};

const CAPTURE: &str = include_str!("fixtures/wave7-umac-idle-control.txt");
const BLOCK_CAPTURE: &str = include_str!("fixtures/wave7-umac-block-idle.txt");
const NAMES: [&str; 2] = ["c000000.wifi", "soc@0:wifi"];
const BOOTS: [BootIdentity; 2] = [
    BootIdentity {
        device: NonZeroU64::MIN,
        generation: NonZeroU64::MIN,
    },
    BootIdentity {
        device: NonZeroU64::MIN.saturating_add(1),
        generation: NonZeroU64::MIN,
    },
];
const BASELINE: u32 = 0x7de;

type Registers = BTreeMap<u32, u32>;

fn block_registers(member: usize) -> Result<Registers, String> {
    BLOCK_CAPTURE
        .lines()
        .filter(|line| {
            line.contains(NAMES[member]) && line.split_whitespace().any(|f| f == "phase=0")
        })
        .map(|line| Ok((hex_field(line, "reg=")?, hex_field(line, "value=")?)))
        .collect()
}

fn hex_field(line: &str, key: &str) -> Result<u32, String> {
    let value = line
        .split_whitespace()
        .find_map(|field| field.strip_prefix(key))
        .ok_or_else(|| format!("missing {key} in {line}"))?;
    u32::from_str_radix(value, 16).map_err(|error| error.to_string())
}

fn capture(member: usize, phase: &str) -> Result<Registers, String> {
    let name = NAMES[member];
    let mut regs = BTreeMap::new();
    for line in CAPTURE
        .lines()
        .filter(|line| line.contains(name) && line.contains("register="))
    {
        regs.insert(hex_field(line, "register=")?, hex_field(line, "value=")?);
    }
    // The exact WBM general-enable preflight is recorded by the
    // mode-22 experiment's admission, not in its idle-step record.
    regs.insert(0xa3_4000, 0x7d);
    let line = CAPTURE
        .lines()
        .find(|line| {
            line.contains("idle-step")
                && line.contains(name)
                && line
                    .split_whitespace()
                    .any(|field| field.strip_prefix("phase=") == Some(phase))
        })
        .ok_or_else(|| format!("missing {name} {phase}"))?;
    for (key, address) in [
        ("fsm=", 0xa4_2004),
        ("intf=", 0xa4_2008),
        ("err=", 0xa4_200c),
        ("signal=", 0xa4_00d8),
        ("nonempty=", 0xa4_00dc),
        ("wbm=", 0xa3_405c),
        ("sequence=", 0xa3_4070),
    ] {
        regs.insert(address, hex_field(line, key)?);
    }
    Ok(regs)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Fault {
    Read,
    Write,
    Changed,
    Deadline,
    Barrier,
}

#[derive(Debug)]
struct Hardware {
    boots: [BootIdentity; 2],
    registers: [Registers; 2],
    held: [Registers; 2],
    restored: [Registers; 2],
    clock: u64,
    writes: Vec<(usize, Register, u32)>,
    fail_after_write: Option<(usize, bool)>,
    fail_read: Option<usize>,
    block_registers: [Registers; 2],
    block_reads: Vec<(usize, usize)>,
    fail_block: Option<usize>,
    block_delay: u64,
    foreign_block: Option<usize>,
}

impl Hardware {
    fn new() -> Result<Self, String> {
        Ok(Self {
            boots: BOOTS,
            registers: [capture(0, "before")?, capture(1, "before")?],
            held: [capture(0, "held")?, capture(1, "held")?],
            restored: [capture(0, "restored")?, capture(1, "restored")?],
            clock: 1,
            writes: Vec::new(),
            fail_after_write: None,
            fail_read: None,
            block_registers: [block_registers(0)?, block_registers(1)?],
            block_reads: Vec::new(),
            fail_block: None,
            block_delay: 0,
            foreign_block: None,
        })
    }

    fn set(&mut self, member: usize, offset: u32, word: u32) {
        self.registers[member].insert(offset, word);
    }

    fn word(&self, member: usize) -> Option<u32> {
        self.registers[member].get(&REQUEST.offset).copied()
    }

    fn read(&self, member: usize) -> Result<Sample, Fault> {
        Sample::read(self.boots[member], |register| {
            if register.space != Space::Device {
                return Err(Fault::Read);
            }
            self.registers[member]
                .get(&register.offset)
                .copied()
                .ok_or(Fault::Read)
        })
        .map_err(|_| Fault::Read)
    }

    fn aggregate(&mut self, member: usize, asserted: bool) {
        // Hypothetical complete indications, not physical evidence.
        self.set(member, 0xa4_00d8, if asserted { 0x1f } else { 0x14 });
        self.set(
            member,
            0xa3_405c,
            if asserted { 0x17_ffff } else { 0x17_4fff },
        );
        self.set(member, 0xa3_4070, if asserted { 0x10 } else { 0 });
    }
}

impl Io for Hardware {
    type Error = Fault;

    fn now(&mut self) -> Result<u64, Fault> {
        self.clock += 1;
        Ok(self.clock)
    }

    fn sample(&mut self, member: usize) -> Result<Sample, Fault> {
        if self.fail_read == Some(member) {
            self.fail_read = None;
            return Err(Fault::Read);
        }
        self.read(member)
    }

    fn block_sample(&mut self, member: usize) -> Result<BlockIdleObservation, Fault> {
        assert!(
            self.registers
                .iter()
                .all(|r| r.get(&REQUEST.offset).is_some_and(|word| word & 1 == 1))
        );
        self.block_reads.push((member, self.writes.len()));
        self.clock += self.block_delay;
        if self.fail_block == Some(member) {
            return Err(Fault::Read);
        }
        let chip = [Chip::Ipq5332, Chip::Qcn6432][member];
        let boot = if self.foreign_block == Some(member) {
            self.boots[1 - member]
        } else {
            self.boots[member]
        };
        BlockIdleObservation::read(boot, chip, |register| {
            if register.space != Space::Device {
                return Err(Fault::Read);
            }
            // Common controller registers come from the actual current
            // model state. The independent stock block capture supplies
            // only the remaining chip-specific debug registers.
            self.registers[member]
                .get(&register.offset)
                .or_else(|| self.block_registers[member].get(&register.offset))
                .copied()
                .ok_or(Fault::Read)
        })
        .map_err(|_| Fault::Read)
    }

    fn change(
        &mut self,
        member: usize,
        original: Baseline,
        asserted: bool,
        deadline: u64,
    ) -> Result<(), Fault> {
        let sample = self.read(member)?;
        if !original.matches(sample, !asserted) || (asserted && sample.baseline() != Some(original))
        {
            return Err(Fault::Changed);
        }
        if self.now()? >= deadline {
            return Err(Fault::Deadline);
        }
        let value = original.word(asserted);
        self.writes.push((member, REQUEST, value));
        self.set(member, REQUEST.offset, value);
        // Replay the actual captured state changes in the model. The only
        // software write above is the request register itself.
        let words = if asserted {
            &self.held[member]
        } else {
            &self.restored[member]
        };
        for offset in [
            0xa4_2004, 0xa4_2008, 0xa4_200c, 0xa4_00d8, 0xa4_00dc, 0xa3_405c, 0xa3_4070,
        ] {
            self.registers[member].insert(offset, *words.get(&offset).ok_or(Fault::Read)?);
        }
        if self.fail_after_write == Some((member, asserted)) {
            self.fail_after_write = None;
            return Err(Fault::Write);
        }
        Ok(())
    }
}

fn trial(deadline: u64, polls: u32) -> Result<Session<Fault>, String> {
    Session::new(BOOTS, deadline, 200, polls).ok_or_else(|| "invalid trial".into())
}

fn start(session: &mut Session<Fault>, hw: &mut Hardware) {
    // All baseline reads precede either request.
    assert_eq!(session.advance(hw), Progress::Waiting);
    assert_eq!(hw.writes, []);
    assert_eq!(session.advance(hw), Progress::Waiting);
    assert_eq!(hw.writes, [(0, REQUEST, BASELINE | 1)]);
    assert_eq!(session.advance(hw), Progress::Waiting);
    assert_eq!(
        hw.writes,
        [(0, REQUEST, BASELINE | 1), (1, REQUEST, BASELINE | 1)]
    );
}

fn finish(session: &mut Session<Fault>, hw: &mut Hardware) -> Result<Outcome, String> {
    for _ in 0..30 {
        if let Progress::Finished(result) = session.advance(hw) {
            return Ok(result);
        }
    }
    Err("diagnostic failed to terminate".into())
}

fn assert_restored(session: &Session<Fault>, hw: &Hardware) -> Result<(), String> {
    for (index, member) in session.members().iter().enumerate() {
        let original = member.baseline.ok_or("missing original")?;
        let restored = member.restored.ok_or("missing restored")?;
        let baseline = original.sample.baseline().ok_or("invalid original")?;
        assert!(baseline.matches(restored.sample, false));
        assert_eq!(hw.word(index), Some(baseline.word(false)));
        assert!(restored.begin_ns <= restored.end_ns);
        assert!(original.end_ns < restored.begin_ns);
    }
    Ok(())
}

#[test]
fn actual_mode22_stall_is_negative_but_restores_both_requests() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    let mut session = trial(1000, 4)?;
    start(&mut session, &mut hw);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::NotIndicated);
    assert_eq!(session.failure(), None);
    assert_eq!(session.polls(), 4);
    assert_restored(&session, &hw)?;
    assert_eq!(
        hw.writes,
        [
            (0, REQUEST, 0x7df),
            (1, REQUEST, 0x7df),
            (1, REQUEST, 0x7de),
            (0, REQUEST, 0x7de),
        ]
    );
    for member in session.members() {
        assert!(member.confirmed && member.restore_attempted);
        assert_eq!(member.held.changes(), 1);
        let held = member.held.last().ok_or("missing held observation")?;
        assert_eq!(held.words.state, 0x11);
        assert_eq!(held.words.interface, 0x0063_000f);
        assert_eq!(held.words.signals, 0x14);
        assert_eq!(held.words.wbm, 0x17_4fff);
        assert_eq!(held.words.sequence, 0);
        // The immediately restored FSM may still be busy, as observed
        // physically. Do not equate restoration with sequencer reset.
        let restored = member.restored.ok_or("missing restored")?;
        assert_eq!(restored.sample.idle.sequencer.busy(), Some(true));
    }
    let writes = hw.writes.clone();
    assert_eq!(
        session.advance(&mut hw),
        Progress::Finished(Outcome::NotIndicated)
    );
    assert_eq!(hw.writes, writes);
    Ok(())
}

#[test]
fn aggregate_indication_requires_both_members_in_same_pass() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    // The original delay fields can differ and must never be replaced.
    hw.set(1, REQUEST.offset, 0x3fe);
    let mut session = trial(1000, 10)?;
    assert_eq!(session.advance(&mut hw), Progress::Waiting);
    assert_eq!(session.advance(&mut hw), Progress::Waiting);
    assert_eq!(session.advance(&mut hw), Progress::Waiting);
    hw.aggregate(0, true);
    assert_eq!(session.advance(&mut hw), Progress::Waiting);
    hw.aggregate(0, false);
    hw.aggregate(1, true);
    assert_eq!(session.advance(&mut hw), Progress::Waiting);
    assert_eq!(hw.writes.len(), 2);
    hw.aggregate(0, true);
    assert_eq!(session.advance(&mut hw), Progress::Waiting);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::Indicated);
    assert_eq!(session.polls(), 3);
    assert_restored(&session, &hw)?;
    assert_eq!(
        hw.writes,
        [
            (0, REQUEST, 0x7df),
            (1, REQUEST, 0x3ff),
            (1, REQUEST, 0x3fe),
            (0, REQUEST, 0x7de),
        ]
    );
    Ok(())
}

#[test]
fn second_uncertain_assertion_is_restored_without_republishing() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    hw.fail_after_write = Some((1, true));
    let mut session = trial(1000, 4)?;
    start(&mut session, &mut hw);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
    assert_eq!(
        session.failure(),
        Some((Some(1), Failure::Access(Fault::Write)))
    );
    assert!(session.members()[1].attempted);
    assert!(!session.members()[1].confirmed);
    assert_restored(&session, &hw)?;
    assert_eq!(
        hw.writes,
        [
            (0, REQUEST, 0x7df),
            (1, REQUEST, 0x7df),
            (1, REQUEST, 0x7de),
            (0, REQUEST, 0x7de),
        ]
    );
    Ok(())
}

#[test]
fn ambiguous_restore_error_survives_successful_readback_and_other_member_restores()
-> Result<(), String> {
    let mut hw = Hardware::new()?;
    let mut session = trial(1000, 1)?;
    start(&mut session, &mut hw);
    hw.fail_after_write = Some((1, false));
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
    assert_eq!(
        session.members()[1].restore_failure,
        Some(Failure::Access(Fault::Write))
    );
    assert_eq!(session.members()[0].restore_failure, None);
    assert_restored(&session, &hw)?;
    assert_eq!(hw.writes.len(), 4);
    Ok(())
}

#[test]
fn foreign_or_unqualified_peer_prevents_any_request() -> Result<(), String> {
    for (offset, value) in [
        (0xa4_0014, 0x5d),
        (REQUEST.offset, 0x7df),
        (REQUEST.offset, 0x1_07de),
        (0xa4_00d0, 1),
        (0xa4_00d4, 3),
        (0xa4_00e0, 1),
        (0xa3_804c, 0),
        (0xa3_4000, 0x7c),
        (0xa4_2004, 0x11),
        (0xa4_200c, 1),
    ] {
        let mut hw = Hardware::new()?;
        hw.set(1, offset, value);
        let mut session = trial(1000, 4)?;
        assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
        assert_eq!(hw.writes, []);
        assert_eq!(session.failure(), Some((Some(1), Failure::Configuration)));
    }
    let mut hw = Hardware::new()?;
    hw.boots[1] = BOOTS[0];
    let mut session = trial(1000, 4)?;
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
    assert_eq!(session.failure(), Some((Some(1), Failure::Foreign)));
    assert_eq!(hw.writes, []);
    assert!(Session::<Fault>::new([BOOTS[0]; 2], 100, 100, 1).is_none());
    Ok(())
}

#[test]
fn changed_peer_configuration_is_never_overwritten_during_restore() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    let mut session = trial(1000, 4)?;
    start(&mut session, &mut hw);
    hw.set(1, 0xa4_00d0, 1);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
    assert_eq!(
        session.members()[1].restore_failure,
        Some(Failure::Configuration)
    );
    let rejected = session.members()[1].rejected.ok_or("lost raw sample")?;
    assert_eq!(rejected.sample.idle.before.request_override, 1);
    assert_eq!(hw.word(1), Some(BASELINE | 1));
    assert_eq!(hw.word(0), Some(BASELINE));
    assert_eq!(
        hw.writes,
        [
            (0, REQUEST, 0x7df),
            (1, REQUEST, 0x7df),
            (0, REQUEST, 0x7de),
        ]
    );
    Ok(())
}

#[test]
fn request_deadline_does_not_consume_restoration_budget() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    let mut session = trial(100, 2000)?;
    start(&mut session, &mut hw);
    hw.clock = 100;
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::NotIndicated);
    assert_eq!(session.polls(), 0);
    assert_restored(&session, &hw)?;
    assert_eq!(hw.writes.len(), 4);
    Ok(())
}

#[test]
fn lost_outer_barrier_prevents_even_restore_writes_and_retains_attempt() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    let mut session = trial(1000, 4)?;
    assert_eq!(session.advance(&mut hw), Progress::Waiting);
    assert_eq!(session.advance(&mut hw), Progress::Waiting);
    session.abandon(Fault::Barrier);
    assert_eq!(
        session.advance(&mut hw),
        Progress::Finished(Outcome::Failed)
    );
    assert_eq!(
        session.failure(),
        Some((None, Failure::Barrier(Fault::Barrier)))
    );
    assert!(session.members()[0].attempted);
    assert!(session.members()[0].restored.is_none());
    assert_eq!(hw.writes, [(0, REQUEST, BASELINE | 1)]);
    Ok(())
}

#[test]
fn history_retains_first_eight_distinct_states_and_actual_final_observation() -> Result<(), String>
{
    let mut hw = Hardware::new()?;
    let mut session = trial(1000, 12)?;
    start(&mut session, &mut hw);
    for value in 1..=12 {
        hw.set(0, 0xa4_2008, 0x0063_0000 | value);
        assert_eq!(session.advance(&mut hw), Progress::Waiting);
    }
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::NotIndicated);
    let history = &session.members()[0].held;
    assert_eq!(history.changes(), 13);
    assert_eq!(history.transitions().count(), 8);
    assert_eq!(
        history.last().ok_or("missing final")?.words.interface,
        0x0063_000c
    );
    assert_eq!(
        history
            .transitions()
            .map(|step| step.words.interface)
            .collect::<Vec<_>>(),
        [
            0x0063_000f,
            0x0063_0001,
            0x0063_0002,
            0x0063_0003,
            0x0063_0004,
            0x0063_0005,
            0x0063_0006,
            0x0063_0007
        ]
    );
    Ok(())
}

#[test]
fn actual_sequencer_error_and_unavailable_read_are_not_normal_negative_results()
-> Result<(), String> {
    for read_error in [false, true] {
        let mut hw = Hardware::new()?;
        let mut session = trial(1000, 4)?;
        start(&mut session, &mut hw);
        if read_error {
            hw.fail_read = Some(1);
        } else {
            hw.set(1, 0xa4_200c, 1);
        }
        assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
        assert_eq!(
            session.failure(),
            Some((
                Some(1),
                if read_error {
                    Failure::Access(Fault::Read)
                } else {
                    Failure::Status
                }
            ))
        );
        assert_restored(&session, &hw)?;
        assert_eq!(hw.writes.len(), 4);
    }
    Ok(())
}

#[test]
fn lost_confirmed_request_is_failure_even_if_original_configuration_returns() -> Result<(), String>
{
    let mut hw = Hardware::new()?;
    let mut session = trial(1000, 4)?;
    start(&mut session, &mut hw);
    // Hardware loses the request without a host write.
    hw.set(1, REQUEST.offset, BASELINE);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
    assert_eq!(session.failure(), Some((Some(1), Failure::Configuration)));
    let member = &session.members()[1];
    let rejected = member.rejected.ok_or("lost raw sample")?;
    assert_eq!(rejected.sample.idle.before.request, BASELINE);
    assert!(member.confirmed && !member.restore_attempted);
    assert_restored(&session, &hw)?;
    assert_eq!(
        hw.writes,
        [
            (0, REQUEST, BASELINE | 1),
            (1, REQUEST, BASELINE | 1),
            (0, REQUEST, BASELINE),
        ]
    );
    Ok(())
}

#[test]
fn request_reasserted_before_final_pair_verification_is_not_rewritten() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    let mut session = trial(1000, 1)?;
    start(&mut session, &mut hw);
    for _ in 0..3 {
        assert_eq!(session.advance(&mut hw), Progress::Waiting);
    }
    assert_eq!(hw.writes.len(), 4);
    hw.set(1, REQUEST.offset, BASELINE | 1);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
    let member = &session.members()[1];
    assert!(member.restored.is_none());
    assert_eq!(member.restore_failure, Some(Failure::Configuration));
    assert_eq!(
        member
            .rejected
            .ok_or("lost raw sample")?
            .sample
            .idle
            .before
            .request,
        BASELINE | 1
    );
    assert_eq!(hw.writes.len(), 4);
    Ok(())
}

#[test]
fn lost_final_outer_barrier_invalidates_an_otherwise_complete_trial() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    let mut session = trial(1000, 1)?;
    start(&mut session, &mut hw);
    hw.aggregate(0, true);
    hw.aggregate(1, true);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::Indicated);
    session.abandon(Fault::Barrier);
    assert_eq!(session.outcome(), Some(Outcome::Failed));
    assert_eq!(
        session.failure(),
        Some((None, Failure::Barrier(Fault::Barrier)))
    );
    assert_restored(&session, &hw)?;
    assert_eq!(hw.writes.len(), 4);
    Ok(())
}

#[test]
fn block_evidence_is_chip_bound_and_sampled_only_inside_held_pair() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    let mut session = trial(1000, 4)?;
    start(&mut session, &mut hw);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::NotIndicated);
    assert_eq!(hw.block_reads, [(0, 2), (1, 2), (0, 2), (1, 2)]);
    assert_restored(&session, &hw)?;
    for (slot, member) in session.members().iter().enumerate() {
        let first = member.blocks.first.ok_or("first blocks")?;
        let last = member.blocks.last.ok_or("last blocks")?;
        assert_eq!((first.poll, last.poll), (1, 4));
        assert_eq!(first.sample.boot(), BOOTS[slot]);
        assert_eq!(first.sample.chip(), [Chip::Ipq5332, Chip::Qcn6432][slot]);
        assert_eq!(
            first.sample.reo_states,
            if slot == 0 {
                [0x4000_0000, 0]
            } else {
                [0, 0x10]
            }
        );
        assert_eq!(first.sample.tqm_sources, 0xfefe_f3ff);
        assert_eq!(first.sample.before.request, BASELINE | 1);
        assert_eq!(first.sample.before, first.sample.after);
        assert!(first.end_ns < last.begin_ns);
        assert!(last.end_ns < member.restored.ok_or("restored")?.begin_ns);
    }
    Ok(())
}

#[test]
fn expired_block_read_does_not_trigger_another_sample_or_request() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    let mut session = trial(100, 4)?;
    start(&mut session, &mut hw);
    hw.block_delay = 100;
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::NotIndicated);
    assert_eq!(session.polls(), 1);
    assert_eq!(hw.block_reads, [(0, 2)]);
    let first = session.members()[0].blocks.first.ok_or("first")?;
    assert!(first.begin_ns < session.deadline() && first.end_ns >= session.deadline());
    assert_eq!(session.members()[0].blocks.last, Some(first));
    assert_eq!(session.members()[1].blocks.first, None);
    let cutoff = session.block_cutoff().ok_or("missing cutoff")?;
    assert_eq!(
        (
            cutoff.poll,
            cutoff.member,
            cutoff.observed_ns,
            cutoff.after_read
        ),
        (1, 0, first.end_ns, true)
    );
    assert_restored(&session, &hw)?;
    assert_eq!(hw.writes.len(), 4);
    Ok(())
}

#[test]
fn block_access_and_foreign_receipt_fail_but_restore_original_requests() -> Result<(), String> {
    for foreign in [false, true] {
        let mut hw = Hardware::new()?;
        let mut session = trial(1000, 4)?;
        start(&mut session, &mut hw);
        if foreign {
            hw.foreign_block = Some(1);
        } else {
            hw.fail_block = Some(1);
        }
        assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
        assert_eq!(
            session.failure(),
            Some((
                Some(1),
                if foreign {
                    Failure::Foreign
                } else {
                    Failure::Access(Fault::Read)
                }
            ))
        );
        assert_eq!(hw.block_reads, [(0, 2), (1, 2)]);
        assert_restored(&session, &hw)?;
        assert_eq!(session.members()[1].blocks.first.is_some(), foreign);
        assert_eq!(hw.writes.len(), 4);
    }
    Ok(())
}

#[test]
fn malformed_block_status_preserves_raw_evidence_and_restores() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    // The local TQM debug control has exactly two defined bits.
    hw.block_registers[1].insert(0xa3_e064, 4);
    let mut session = trial(1000, 4)?;
    start(&mut session, &mut hw);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::Failed);
    assert_eq!(session.failure(), Some((Some(1), Failure::Status)));
    assert_eq!(hw.block_reads, [(0, 2), (1, 2)]);
    let block = session.members()[1]
        .blocks
        .first
        .ok_or("original malformed block")?;
    assert_eq!(block.sample.tqm_control, 4);
    assert!(block.sample.tqm_debug().is_none());
    assert_restored(&session, &hw)?;
    Ok(())
}

#[test]
fn firmware_general_gate_configuration_is_retained_across_idle_request() -> Result<(), String> {
    let mut hw = Hardware::new()?;
    for member in 0..2 {
        hw.set(member, 0xa3_4000, 0x60);
    }
    let mut session = trial(1000, 4)?;
    start(&mut session, &mut hw);
    assert_eq!(finish(&mut session, &mut hw)?, Outcome::NotIndicated);
    assert_restored(&session, &hw)?;
    for regs in &hw.registers {
        assert_eq!(regs.get(&0xa3_4000), Some(&0x60));
    }
    Ok(())
}
