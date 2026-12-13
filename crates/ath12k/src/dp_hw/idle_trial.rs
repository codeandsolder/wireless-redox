// SPDX-License-Identifier: GPL-2.0-only
//! Reversible ordinary UMAC idle-request experiment on the original pair.
//!
//! The physical mode-22 capture established request publication, not
//! aggregate idle or a fabric fence. Only `SW_IDLE_REQ` is changed. Both
//! original powered mappings and all earlier producer stops are retained
//! by the caller; no observation authorizes DMA release.

use super::{
    WBM_BASE, device,
    observation::{
        BlockIdleObservation, Error as ReadError, IdleControl, IdleObservation, WbmIdleStatus,
    },
};
use crate::{ce_hw::Chip, srng_hw::Register, transport::BootIdentity};

/// Exact ordinary request register; no software override is written.
pub const REQUEST: Register = device(0x00a4_00cc);
/// Physically qualified WBM general-enable configuration (mode 22).
const WBM_ENABLED: u32 = 0x7d;
/// Exact firmware WBM pre-reset mask held, not a drain witness.
const WBM_GENERAL_STOPPED: u32 = 0x60;

/// The normal controller and separately bracketed WBM configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    /// Original common-controller sample.
    pub idle: IdleObservation,
    /// WBM general-enable before the common observation.
    pub wbm_before: u32,
    /// WBM general-enable after the common observation.
    pub wbm_after: u32,
}

impl Sample {
    /// Read all original request prerequisites without changing hardware.
    ///
    /// # Errors
    /// An unavailable or inaccessible register rejects the sample.
    pub fn read<E>(
        boot: BootIdentity,
        mut read: impl FnMut(Register) -> Result<u32, E>,
    ) -> Result<Self, ReadError<E>> {
        let wbm_before = super::peer::word(&mut read, WBM_BASE)?;
        let idle = IdleObservation::read(boot, &mut read)?;
        let wbm_after = super::peer::word(&mut read, WBM_BASE)?;
        Ok(Self {
            idle,
            wbm_before,
            wbm_after,
        })
    }

    /// Exact decoded status layouts and absence of sequencer error flags.
    /// The interface and state numbers remain raw diagnostics.
    #[must_use = "distinguish malformed or errored status from a normal negative idle result"]
    pub fn valid_status(self) -> bool {
        self.idle.missing_signals().is_some()
            && self.idle.sequencer.main_state().is_some()
            && self.idle.sequencer.interface & !0x00ff_ffff == 0
            && self.idle.sequencer.error_flags() == Some(0)
            && WbmIdleStatus::decode(self.idle.wbm_status, self.idle.wbm_sequence).is_some()
    }

    /// The original mode-22 request configuration, with arbitrary original
    /// valid delay fields preserved. No overrides or block masks allowed.
    #[must_use = "do not write the ordinary request outside its original configuration"]
    pub fn baseline(self) -> Option<Baseline> {
        if self.idle.before.request & !0xffff != 0
            || self.idle.before.request & 1 != 0
            || !matches!(self.wbm_before, WBM_ENABLED | WBM_GENERAL_STOPPED)
            || self.idle.before.request_override != 0
            || self.idle.before.fsm != 1
            || self.idle.before.response_override != 0
            || !self.valid_status()
            || self.idle.sequencer.main_state() != Some(0)
            || self.idle.sequencer.busy() != Some(false)
            || self.idle.sequencer.error_flags() != Some(0)
        {
            return None;
        }
        let baseline = Baseline {
            boot: self.idle.boot(),
            control: self.idle.before,
            wbm: self.wbm_before,
        };
        baseline.matches(self, false).then_some(baseline)
    }
}

/// The original boot and request control; constructed only from a valid
/// bracketed, unrequested physical sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Baseline {
    boot: BootIdentity,
    control: IdleControl,
    wbm: u32,
}

impl Baseline {
    /// Original member identity.
    #[must_use = "check the original powered member"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// The only request word the adapter may write for this original state.
    #[must_use = "write only the original request bit"]
    pub const fn word(self, requested: bool) -> u32 {
        self.control.request | requested as u32
    }

    /// Verify the original held request around the separate block sample.
    /// No chip-specific debug word is interpreted as a fence.
    #[must_use = "bind diagnostic registers to the original held request"]
    pub fn matches_block(self, sample: BlockIdleObservation) -> bool {
        let expected = IdleControl {
            request: self.word(true),
            ..self.control
        };
        sample.boot() == self.boot && sample.before == expected && sample.after == expected
    }

    /// Reobserve the exact original configuration, with only the request
    /// bit optionally set. Dynamic idle indications may legitimately move.
    #[must_use = "verify the original request and unchanged companion configuration"]
    pub fn matches(self, sample: Sample, requested: bool) -> bool {
        let expected = IdleControl {
            request: self.word(requested),
            ..self.control
        };
        self.boot == sample.idle.boot()
            && sample.idle.rtl == 0x5c
            && sample.idle.before == expected
            && sample.idle.after == expected
            && sample.idle.reo_flush_control == 3
            && sample.wbm_before == self.wbm
            && sample.wbm_after == self.wbm
    }
}

/// Original powered register access, bracketed by the caller's retained
/// group, parser, CE and peer-admission barriers.
pub trait Io {
    /// Original access/clock failure.
    type Error: Copy;

    /// Monotonic nanosecond clock.
    ///
    /// # Errors
    /// Clock unavailable or not representable.
    fn now(&mut self) -> Result<u64, Self::Error>;

    /// Read one original member.
    ///
    /// # Errors
    /// Any invalid or unavailable original mapping.
    fn sample(&mut self, member: usize) -> Result<Sample, Self::Error>;

    /// Read the exact chip-specific REO, TQM and WBM register bank.
    ///
    /// # Errors
    /// Invalid or unavailable original mapping.
    fn block_sample(&mut self, member: usize) -> Result<BlockIdleObservation, Self::Error>;

    /// Change only the original `SW_IDLE_REQ` bit. The backend must freshly
    /// verify the exact expected baseline (assert: clear; restore: set)
    /// and deadline before writing. A failed operation may have written.
    ///
    /// # Errors
    /// Changed baseline, expired deadline, or uncertain access.
    fn change(
        &mut self,
        member: usize,
        original: Baseline,
        asserted: bool,
        deadline: u64,
    ) -> Result<(), Self::Error>;
}

/// Exact time bracket of a sequential (not atomic) sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Timed {
    /// Monotonic time before reading.
    pub begin_ns: u64,
    /// Monotonic time after reading.
    pub end_ns: u64,
    /// Actual original registers.
    pub sample: Sample,
}

/// One chip-specific observation bracketed by the original held request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockTimed {
    /// Original paired poll index (one-based).
    pub poll: u32,
    /// Monotonic time before the block reads.
    pub begin_ns: u64,
    /// Monotonic time after the block reads.
    pub end_ns: u64,
    /// Original raw block registers and request brackets.
    pub sample: BlockIdleObservation,
}

/// The first and latest actual block observations. A timeout can leave
/// only the first observation or only one member of a subsequent pair.
/// Never fill missing evidence with a previous poll's value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlockHistory {
    /// First actual observation.
    pub first: Option<BlockTimed>,
    /// Latest actual observation, equal to first when only one was read.
    pub last: Option<BlockTimed>,
}

impl BlockHistory {
    fn record(&mut self, sample: BlockTimed) {
        self.first.get_or_insert(sample);
        self.last = Some(sample);
    }
}

/// First actual observation of the original deadline during the optional
/// block snapshot. A skipped read is not a fabricated empty sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockCutoff {
    /// Paired poll whose extra block read was bounded.
    pub poll: u32,
    /// Physical member at which the cutoff was observed.
    pub member: usize,
    /// Monotonic time at or after the original request deadline.
    pub observed_ns: u64,
    /// True if the member's original read completed before this check.
    pub after_read: bool,
}

/// Raw common sequencer/status transition. Do not assign semantics to
/// undocumented interface bits or state numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Words {
    /// Normal request control.
    pub request: u32,
    /// Main state and busy.
    pub state: u32,
    /// Raw request/response interface.
    pub interface: u32,
    /// Raw error and software error-data.
    pub error: u32,
    /// Five idle indications.
    pub signals: u32,
    /// Nonempty indications.
    pub nonempty: u32,
    /// WBM idle status.
    pub wbm: u32,
    /// WBM idle sequence.
    pub sequence: u32,
}

impl From<Sample> for Words {
    fn from(sample: Sample) -> Self {
        let idle = sample.idle;
        Self {
            request: idle.before.request,
            state: idle.sequencer.state,
            interface: idle.sequencer.interface,
            error: idle.sequencer.error,
            signals: idle.signals,
            nonempty: idle.nonempty,
            wbm: idle.wbm_status,
            sequence: idle.wbm_sequence,
        }
    }
}

/// A distinct observed transition and its real time bracket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Transition {
    /// Sample start.
    pub begin_ns: u64,
    /// Sample end.
    pub end_ns: u64,
    /// Raw transition words.
    pub words: Words,
}

impl From<Timed> for Transition {
    fn from(sample: Timed) -> Self {
        Self {
            begin_ns: sample.begin_ns,
            end_ns: sample.end_ns,
            words: sample.sample.into(),
        }
    }
}

/// Store the first eight distinct sampled states and the latest sample.
/// Count all observed changes even when storage is full; samples are
/// sequential, so an unobserved short transition remains possible.
#[derive(Debug, Default)]
pub struct History {
    first: [Option<Transition>; 8],
    last: Option<Transition>,
    samples: u32,
    changes: u32,
}

impl History {
    fn record(&mut self, timed: Timed) {
        let next = Transition::from(timed);
        self.samples = self.samples.saturating_add(1);
        if self.last.is_none_or(|last| last.words != next.words) {
            if let Some(slot) = self.first.get_mut(self.changes as usize) {
                *slot = Some(next);
            }
            self.changes = self.changes.saturating_add(1);
        }
        self.last = Some(next);
    }

    /// Retained distinct transitions in original order.
    pub fn transitions(&self) -> impl Iterator<Item = &Transition> {
        self.first.iter().flatten()
    }

    /// Latest actual sample, even after the history fills.
    #[must_use = "retain the final actual idle observation"]
    pub const fn last(&self) -> Option<Transition> {
        self.last
    }

    /// Total successfully read samples.
    #[must_use = "report the actual observation coverage"]
    pub const fn samples(&self) -> u32 {
        self.samples
    }

    /// Total sampled distinct states, including the first one.
    #[must_use = "report history overflow rather than hiding later changes"]
    pub const fn changes(&self) -> u32 {
        self.changes
    }
}

/// Diagnostic failure; restoration evidence is retained separately.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// Original access/clock error.
    Access(E),
    /// Foreign or duplicate physical incarnation.
    Foreign,
    /// Invalid or changed original request configuration.
    Configuration,
    /// The original request deadline expired during publication.
    Deadline,
    /// The sampled clock moved backwards.
    Clock,
    /// Original outer producer, mapping, or powered barrier was lost.
    Barrier(E),
    /// A sampled sequencer error or unsupported status layout.
    Status,
}

/// Terminal observation result after attempting exact restoration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Both members reported aggregate idle in one paired pass.
    /// The original request has now been cleared; not a held fence.
    Indicated,
    /// No paired idle indication before the original bound.
    NotIndicated,
    /// A diagnostic or restoration operation failed.
    Failed,
}

/// Bounded progress; no phase releases an original DMA owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// One further bounded pass is needed.
    Waiting,
    /// Terminal outcome, with retained per-member receipts.
    Finished(Outcome),
}

/// Per-member evidence, independent of the paired result.
#[derive(Debug)]
pub struct Member<E> {
    /// Original pre-publication sample.
    pub baseline: Option<Timed>,
    /// Original request write was attempted (even if access failed).
    pub attempted: bool,
    /// Original asserted configuration was actually observed.
    pub confirmed: bool,
    /// Actual held transition history.
    pub held: History,
    /// Actual first common-status poll, distinct from assertion confirmation.
    pub first_poll: Option<Transition>,
    /// Separate held chip-specific diagnostic observations.
    pub blocks: BlockHistory,
    /// Original restore write was attempted (never blindly retried).
    pub restore_attempted: bool,
    /// Final exact original unrequested sample, if established.
    pub restored: Option<Timed>,
    /// First sampled incompatible configuration, status, boot or deadline.
    pub rejected: Option<Timed>,
    /// First member-specific restoration failure.
    pub restore_failure: Option<Failure<E>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Baseline,
    Assert(usize),
    Poll,
    Restore(usize),
    Verify,
    Finished,
}

/// The original paired diagnostic cursor. It is not reusable after any
/// terminal outcome and has no API to produce a retirement witness.
#[derive(Debug)]
pub struct Session<E> {
    boots: [BootIdentity; 2],
    members: [Member<E>; 2],
    phase: Phase,
    deadline: u64,
    restore_budget: u64,
    restore_deadline: Option<u64>,
    last_clock: Option<u64>,
    max_polls: u32,
    polls: u32,
    block_cutoff: Option<BlockCutoff>,
    outcome: Outcome,
    failure: Option<(Option<usize>, Failure<E>)>,
}

impl<E: Copy> Session<E> {
    /// Retain the original absolute request deadline and independent
    /// restoration budget. Both bounds are required.
    #[must_use = "retain this cursor through every uncertain write"]
    pub fn new(
        boots: [BootIdentity; 2],
        deadline: u64,
        restore_budget: u64,
        max_polls: u32,
    ) -> Option<Self> {
        if boots[0].device == boots[1].device || restore_budget == 0 || max_polls == 0 {
            return None;
        }
        Some(Self {
            boots,
            members: core::array::from_fn(|_| Member {
                baseline: None,
                attempted: false,
                confirmed: false,
                held: History::default(),
                first_poll: None,
                blocks: BlockHistory::default(),
                restore_attempted: false,
                restored: None,
                rejected: None,
                restore_failure: None,
            }),
            phase: Phase::Baseline,
            deadline,
            restore_budget,
            restore_deadline: None,
            last_clock: None,
            max_polls,
            polls: 0,
            block_cutoff: None,
            outcome: Outcome::Failed,
            failure: None,
        })
    }

    /// Original physical member identities.
    #[must_use = "bind the original powered pair"]
    pub const fn boots(&self) -> [BootIdentity; 2] {
        self.boots
    }

    /// Retained first diagnostic failure, if any.
    #[must_use = "report the first diagnostic failure without replacing it"]
    pub const fn failure(&self) -> Option<(Option<usize>, Failure<E>)> {
        self.failure
    }

    /// Per-member original observations.
    #[must_use = "preserve actual request and restoration history"]
    pub const fn members(&self) -> &[Member<E>; 2] {
        &self.members
    }

    /// Original absolute request deadline; never extended for diagnostics.
    #[must_use = "report the original time bound"]
    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    /// Original bounded poll count.
    #[must_use = "report the original poll bound"]
    pub const fn max_polls(&self) -> u32 {
        self.max_polls
    }

    /// Actual cutoff of extra block reads, if the original deadline won.
    #[must_use = "distinguish a missing sample from a skipped read"]
    pub const fn block_cutoff(&self) -> Option<BlockCutoff> {
        self.block_cutoff
    }

    /// Actual number of paired observation passes.
    #[must_use = "report observation coverage"]
    pub const fn polls(&self) -> u32 {
        self.polls
    }

    /// Terminal result, if all diagnostic activity is finished.
    #[must_use = "do not use an incomplete observation as a result"]
    pub const fn outcome(&self) -> Option<Outcome> {
        match self.phase {
            Phase::Finished => Some(self.outcome),
            _ => None,
        }
    }

    /// A lost outer barrier forbids further MMIO, including restoration.
    /// Preserve the original partial evidence for physical cold removal.
    pub fn abandon(&mut self, reason: E) {
        self.failure.get_or_insert((None, Failure::Barrier(reason)));
        self.outcome = Outcome::Failed;
        self.phase = Phase::Finished;
    }

    fn clock<I: Io<Error = E>>(&mut self, io: &mut I) -> Result<u64, Failure<E>> {
        let now = io.now().map_err(Failure::Access)?;
        if self.last_clock.is_some_and(|last| now < last) {
            return Err(Failure::Clock);
        }
        self.last_clock = Some(now);
        Ok(now)
    }

    fn sample<I: Io<Error = E>>(&mut self, io: &mut I, member: usize) -> Result<Timed, Failure<E>> {
        let begin_ns = self.clock(io)?;
        let sample = io.sample(member).map_err(Failure::Access)?;
        let end_ns = self.clock(io)?;
        let timed = Timed {
            begin_ns,
            end_ns,
            sample,
        };
        if sample.idle.boot() != self.boots[member] {
            self.reject(member, timed);
            return Err(Failure::Foreign);
        }
        Ok(timed)
    }

    fn reject(&mut self, member: usize, sample: Timed) {
        self.members[member].rejected.get_or_insert(sample);
    }

    fn original(&self, member: usize) -> Result<Baseline, Failure<E>> {
        self.members[member]
            .baseline
            .and_then(|sample| sample.sample.baseline())
            .ok_or(Failure::Configuration)
    }

    fn expect<I: Io<Error = E>>(
        &mut self,
        io: &mut I,
        member: usize,
        asserted: bool,
    ) -> Result<Timed, Failure<E>> {
        let original = self.original(member)?;
        let sample = self.sample(io, member)?;
        if !original.matches(sample.sample, asserted) {
            self.reject(member, sample);
            return Err(Failure::Configuration);
        }
        Ok(sample)
    }

    fn fail(&mut self, member: usize, reason: Failure<E>) {
        self.failure.get_or_insert((Some(member), reason));
        self.outcome = Outcome::Failed;
        self.phase = Phase::Restore(1);
    }

    const fn start_restore(&mut self, outcome: Outcome) {
        self.outcome = outcome;
        self.phase = Phase::Restore(1);
    }

    fn preflight<I: Io<Error = E>>(&mut self, io: &mut I) {
        for member in 0..2 {
            match self.sample(io, member) {
                Ok(sample) => {
                    self.members[member].baseline = Some(sample);
                    if sample.sample.baseline().is_none() {
                        self.reject(member, sample);
                        self.fail(member, Failure::Configuration);
                        self.phase = Phase::Finished; // no writes occurred
                        return;
                    }
                    if sample.end_ns >= self.deadline {
                        self.reject(member, sample);
                        self.fail(member, Failure::Deadline);
                        self.phase = Phase::Finished;
                        return;
                    }
                }
                Err(reason) => {
                    self.fail(member, reason);
                    self.phase = Phase::Finished;
                    return;
                }
            }
        }
        self.phase = Phase::Assert(0);
    }

    fn assert<I: Io<Error = E>>(&mut self, io: &mut I, member: usize) {
        // Reobserve both originals before publishing either request.
        for index in 0..2 {
            let asserted = self.members[index].confirmed;
            match self.expect(io, index, asserted) {
                Ok(sample) if sample.end_ns < self.deadline => {
                    if asserted {
                        self.members[index].held.record(sample);
                    }
                    if !sample.sample.valid_status() {
                        self.reject(index, sample);
                        self.fail(index, Failure::Status);
                        return;
                    }
                    // The unrequested peer must still be in the original
                    // idle FSM baseline before a new request is asserted.
                    if !asserted && sample.sample.baseline().is_none() {
                        self.reject(index, sample);
                        self.fail(index, Failure::Configuration);
                        return;
                    }
                }
                Ok(sample) => {
                    self.reject(index, sample);
                    self.fail(index, Failure::Deadline);
                    return;
                }
                Err(reason) => {
                    self.fail(index, reason);
                    return;
                }
            }
        }
        let Ok(original) = self.original(member) else {
            self.fail(member, Failure::Configuration);
            return;
        };
        self.members[member].attempted = true;
        if let Err(error) = io.change(member, original, true, self.deadline) {
            self.fail(member, Failure::Access(error));
            return;
        }
        match self.expect(io, member, true) {
            Ok(sample) => {
                self.members[member].confirmed = true;
                self.members[member].held.record(sample);
                if !sample.sample.valid_status() {
                    self.reject(member, sample);
                    self.fail(member, Failure::Status);
                } else if sample.end_ns >= self.deadline {
                    self.reject(member, sample);
                    self.fail(member, Failure::Deadline);
                } else {
                    self.phase = if member == 0 {
                        Phase::Assert(1)
                    } else {
                        Phase::Poll
                    };
                }
            }
            Err(reason) => self.fail(member, reason),
        }
    }

    #[inline(never)]
    fn capture_blocks<I: Io<Error = E>>(&mut self, io: &mut I) -> bool {
        // Only called after a complete original held poll. No extra reads
        // once its absolute deadline expires. A late read is retained as
        // historical evidence, but cannot extend polling or authorize writes.
        for (member, chip) in [Chip::Ipq5332, Chip::Qcn6432].into_iter().enumerate() {
            let begin_ns = match self.clock(io) {
                Ok(now) if now < self.deadline => now,
                Ok(now) => {
                    self.block_cutoff = Some(BlockCutoff {
                        poll: self.polls,
                        member,
                        observed_ns: now,
                        after_read: false,
                    });
                    return false;
                }
                Err(reason) => {
                    self.fail(member, reason);
                    return false;
                }
            };
            let sample = match io.block_sample(member) {
                Ok(sample) => sample,
                Err(error) => {
                    self.fail(member, Failure::Access(error));
                    return false;
                }
            };
            let end_ns = match self.clock(io) {
                Ok(now) => now,
                Err(reason) => {
                    self.fail(member, reason);
                    return false;
                }
            };
            self.members[member].blocks.record(BlockTimed {
                poll: self.polls,
                begin_ns,
                end_ns,
                sample,
            });
            if sample.chip() != chip || sample.boot() != self.boots[member] {
                self.fail(member, Failure::Foreign);
                return false;
            }
            if !self
                .original(member)
                .is_ok_and(|original| original.matches_block(sample))
            {
                self.fail(member, Failure::Configuration);
                return false;
            }
            if !sample.valid_status() {
                self.fail(member, Failure::Status);
                return false;
            }
            if end_ns >= self.deadline {
                self.block_cutoff = Some(BlockCutoff {
                    poll: self.polls,
                    member,
                    observed_ns: end_ns,
                    after_read: true,
                });
                return false;
            }
        }
        true
    }

    fn poll<I: Io<Error = E>>(&mut self, io: &mut I) {
        match self.clock(io) {
            Ok(now) if now < self.deadline && self.polls < self.max_polls => (),
            Ok(_) => {
                self.start_restore(Outcome::NotIndicated);
                return;
            }
            Err(reason) => {
                self.fail(0, reason);
                return;
            }
        }
        self.polls += 1;
        let mut indicated = true;
        let mut timely = true;
        for member in 0..2 {
            match self.expect(io, member, true) {
                Ok(sample) => {
                    self.members[member].held.record(sample);
                    if self.polls == 1 {
                        self.members[member].first_poll = Some(sample.into());
                    }
                    if !sample.sample.valid_status() {
                        self.reject(member, sample);
                        self.fail(member, Failure::Status);
                        return;
                    }
                    indicated &= sample.sample.idle.aggregate_idle_indicated();
                    timely &= sample.end_ns < self.deadline;
                }
                Err(reason) => {
                    self.fail(member, reason);
                    return;
                }
            }
        }
        let complete = indicated && timely;
        // Observe block-specific residuals on the first fully held poll
        // and, when there is time, the final poll. Never add a new
        // publication, retry a failed sample, or extend the deadline.
        if timely && (self.polls == 1 || complete || self.polls == self.max_polls) {
            timely = self.capture_blocks(io);
            if self.phase != Phase::Poll {
                return; // the original failure owns restoration
            }
        }
        if complete {
            self.start_restore(Outcome::Indicated);
        } else if !timely || self.polls == self.max_polls {
            self.start_restore(Outcome::NotIndicated);
        }
    }

    fn restore_member<I: Io<Error = E>>(
        &mut self,
        io: &mut I,
        member: usize,
    ) -> Result<Timed, Failure<E>> {
        let original = self.original(member)?;
        let now = self.clock(io)?;
        let deadline = *self
            .restore_deadline
            .get_or_insert_with(|| now.saturating_add(self.restore_budget));
        let sample = self.sample(io, member)?;
        if sample.end_ns >= deadline {
            self.reject(member, sample);
            return Err(Failure::Deadline);
        }
        if original.matches(sample.sample, false) {
            // An uncertain assertion may have had no effect. If a
            // confirmed request vanished, retain the restoration but
            // never report an uninterrupted successful observation.
            if self.members[member].confirmed {
                self.reject(member, sample);
                self.failure
                    .get_or_insert((Some(member), Failure::Configuration));
                self.outcome = Outcome::Failed;
            }
            return Ok(sample);
        }
        if !self.members[member].attempted || !original.matches(sample.sample, true) {
            self.reject(member, sample);
            return Err(Failure::Configuration);
        }
        self.members[member].restore_attempted = true;
        // An errored restore may still have reached hardware. Always
        // read back, retaining the original error even if it is clear.
        if let Err(error) = io.change(member, original, false, deadline) {
            self.members[member].restore_failure = Some(Failure::Access(error));
            self.outcome = Outcome::Failed;
        }
        let sample = self.expect(io, member, false)?;
        if sample.end_ns >= deadline {
            self.reject(member, sample);
            return Err(Failure::Deadline);
        }
        Ok(sample)
    }

    fn restore<I: Io<Error = E>>(&mut self, io: &mut I, member: usize) {
        match self.restore_member(io, member) {
            Ok(sample) => self.members[member].restored = Some(sample),
            Err(reason) => {
                self.members[member].restore_failure.get_or_insert(reason);
                self.outcome = Outcome::Failed;
            }
        }
        self.phase = if member == 1 {
            Phase::Restore(0)
        } else {
            Phase::Verify
        };
    }

    fn verify<I: Io<Error = E>>(&mut self, io: &mut I) {
        // Even a member which failed restoration is sampled once more
        // for evidence, but no late coincidental value repairs a fault.
        for member in 0..2 {
            match self.expect(io, member, false) {
                Ok(sample) if self.restore_deadline.is_some_and(|end| sample.end_ns < end) => {
                    self.members[member].restored = Some(sample);
                }
                Ok(sample) => {
                    self.reject(member, sample);
                    self.members[member].restored = None;
                    self.members[member]
                        .restore_failure
                        .get_or_insert(Failure::Deadline);
                    self.outcome = Outcome::Failed;
                }
                Err(reason) => {
                    self.members[member].restore_failure.get_or_insert(reason);
                    self.members[member].restored = None;
                    self.outcome = Outcome::Failed;
                }
            }
        }
        self.phase = Phase::Finished;
    }

    /// Advance the original cursor by one bounded pass. Both baseline
    /// observations precede any write; restoration visits each member in
    /// reverse publication order, even after a one-sided failure.
    #[inline(never)]
    pub fn advance<I: Io<Error = E>>(&mut self, io: &mut I) -> Progress {
        match self.phase {
            Phase::Baseline => self.preflight(io),
            Phase::Assert(member) => self.assert(io, member),
            Phase::Poll => self.poll(io),
            Phase::Restore(member) => self.restore(io, member),
            Phase::Verify => self.verify(io),
            Phase::Finished => (),
        }
        self.outcome().map_or(Progress::Waiting, Progress::Finished)
    }
}
