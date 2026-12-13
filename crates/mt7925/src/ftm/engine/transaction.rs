// SPDX-License-Identifier: GPL-2.0-only
//! Ordered, bounded TOAE measurement on an independently owned PHY.

use core::num::{NonZeroU32, NonZeroU64};

use super::{
    Banks, Coefficient, CoefficientImage, CoefficientUpload, EngineInput, Preparation,
    RegisterChange, StageConfig, candidate_selector,
};
use crate::{
    ftm::{
        COUNTER_MASK, PhyTimingInput, TimingInput,
        correction::{SecondLane, TableAdjustment, TimestampCorrection},
        fine::{FineDelayCandidate, FineEstimate, FineSearch},
    },
    session::Epoch,
};

const RESET: u32 = 0x830a_5bc4;
const RESET_MASK: u32 = 1 << 17;
const ENGINE_MODE: u32 = 0x830a_481c;
const BUSY_MASK: u32 = 0x1ff;
const MAX_OPERATION_POLLS: u32 = 0xfa00;

/// Host-owned identity of a particular timing report, independent of the
/// wrapping hardware selector. The platform allocates a new serial for each
/// admitted latch within a device boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EngineOwner {
    /// Existing driver device instance and boot identity.
    pub epoch: Epoch,
    /// Unique report serial within that boot.
    pub report: NonZeroU64,
}

/// Indexed selector readback capability of the owned physical engine.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SelectorReadback {
    /// Read the physical selector whenever the algorithm needs it.
    Live,
    /// Under exclusive ownership, coefficient and candidate reads echo
    /// the last successful write with command bit 4 cleared. The backend
    /// must establish both families for the actual silicon/route.
    CommandBitCleared,
    /// Independently witnessed coefficient-command echo only.
    Coefficient,
    /// Independently witnessed candidate-command echo only.
    Candidate,
}

impl SelectorReadback {
    const fn predicts(self, value: u32) -> bool {
        // The command strobe itself is cleared on readback. The family
        // remains the same during the subsequent bit-0 set/clear writes.
        match value & 0x0e {
            4 => matches!(self, Self::Coefficient | Self::CommandBitCleared),
            10 => matches!(self, Self::Candidate | Self::CommandBitCleared),
            _ => false,
        }
    }
}

/// Register access by the exclusive owner of a live timing report.
///
/// The platform must serialize the physical PHY, both receive banks and
/// PCI remaps; exclude the MCU timing-report handler; and guard each
/// access against a revoked device/latch epoch. Ordinary MMIO ownership
/// or a set availability bit alone does not satisfy this contract.
/// The caller retains the unacknowledged report until cleanup completes.
pub trait EngineIo {
    /// Platform access or ownership failure.
    type Error;

    /// Verify that the exact original report is owned and return its boot and report identity.
    ///
    /// # Errors
    /// The latch, route, power state or ownership epoch is no longer valid.
    fn verify_owner(&mut self) -> Result<EngineOwner, Self::Error>;

    /// Report the verified selector semantics for this owned engine.
    fn selector_readback(&self) -> SelectorReadback;

    /// Consume the previously certified coefficient image before preparation.
    ///
    /// Invalidate the stored certificate even when returning an image:
    /// interrupted preparation, partial upload, cancellation, or destruction
    /// of a pending transaction must not leave an old image reusable.
    /// Return an image only if the backend independently establishes
    /// retention across the forthcoming preparation and current ownership,
    /// RF, reset and power epochs. Otherwise return None.
    fn take_resident_coefficients(&mut self, banks: Banks) -> Option<CoefficientImage>;

    /// A complete transaction and verified cleanup left this exact image
    /// programmed in the engine. A backend may retain a certificate only
    /// while independently guaranteeing physical RAM retention. The report
    /// owner still has to acknowledge the latch; invalidation on later
    /// ownership, reset, configuration or power changes is the backend's
    /// responsibility. No certificate is returned on abort or failure.
    fn retain_coefficients(&mut self, banks: Banks, image: CoefficientImage);

    /// Read one device physical register.
    ///
    /// # Errors
    /// Access failed or the ownership epoch changed.
    fn read(&mut self, address: u32) -> Result<u32, Self::Error>;

    /// Write one device physical register.
    ///
    /// # Errors
    /// Access failed or the ownership epoch changed. A failed write may
    /// already have reached the device.
    fn write(&mut self, address: u32, value: u32) -> Result<(), Self::Error>;

    /// Wait the recovered busy-poll interval in microseconds.
    fn delay_us(&mut self, microseconds: u32);
}

/// Physical retirement of the exact timing latch after engine cleanup.
pub trait ReportIo: EngineIo {
    /// Atomically revalidate the supplied owner, acknowledge only its latch,
    /// and verify that the ready indication actually clears.
    ///
    /// The platform must serialize retirement against reset, route changes,
    /// and admission of another latch. On uncertain write or readback,
    /// require recovery; never retry against an unidentified latch.
    ///
    /// # Errors
    /// Owner mismatch, uncertain acknowledgement or lost physical ownership.
    fn acknowledge(&mut self, owner: EngineOwner) -> Result<(), Self::Error>;
}

/// Original retained residual scratch for the ordinary estimator.
///
/// The first stage does not update this history. A newly owned engine
/// must import the actual retained value, or use zero after a known
/// initialization of the scratch. Discard history after ownership loss.
#[derive(Debug, Eq, PartialEq)]
pub struct EngineHistory {
    epoch: Epoch,
    residual: Option<u32>,
}

impl EngineHistory {
    /// Seed the original 19-bit residual scratch for the identified boot.
    #[must_use = "carry history across passes and consecutive reports"]
    pub const fn from_residual(epoch: Epoch, word: u32) -> Self {
        Self {
            epoch,
            residual: Some(word & 0x7_ffff),
        }
    }

    /// Retained residual, absent after a failed cleanup or ownership loss.
    #[must_use = "reinitialize only with a new verified hardware epoch"]
    pub const fn residual(&self) -> Option<u32> {
        self.residual
    }
}

/// Completed estimator output, before calibrated timestamp conversion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EngineMeasurement {
    /// Averaged signed fine-estimator correction.
    pub estimate: FineEstimate,
    /// Number of completed passes.
    pub passes: u8,
    /// Total number of completed search stages across those passes.
    pub stages: u16,
}

/// Specific transaction or cleanup error.
#[derive(Debug, Eq, PartialEq)]
pub enum EngineFault<E> {
    /// Invalid or unsupported input, bank/reset geometry or history.
    Input,
    /// Missing fine-engine availability or unexpected engine mode.
    Unavailable,
    /// Engine already busy before the transaction.
    Busy,
    /// Ownership of this report or hardware epoch failed verification.
    Ownership(E),
    /// The owner belongs to a different device or boot generation.
    EpochChanged,
    /// A different report was admitted within the same boot.
    ReportChanged,
    /// The transaction has already terminated.
    Terminated,
    /// Physical selector readback disagrees with the verified write model.
    SelectorChanged,
    /// Physical register access failed.
    Io(E),
    /// A busy-poll operation or the whole transaction exhausted its budget.
    Timeout,
    /// No signal power in the entire freshly read candidate prefix.
    EmptySamples,
    /// Original signed estimator result is not representable.
    Estimate,
}

/// Failure classification that retains the result of attempted cleanup.
#[derive(Debug, Eq, PartialEq)]
pub enum EngineFailure<E> {
    /// Rejected before modifying the engine.
    Rejected(EngineFault<E>),
    /// Measurement failed after potentially modifying the engine.
    Interrupted {
        /// Original failure.
        cause: EngineFault<E>,
        /// Cleanup failed, requiring recovery without acknowledging the latch.
        cleanup: Result<(), EngineFault<E>>,
    },
    /// A valid estimate cannot be returned because final cleanup failed.
    Cleanup(EngineFault<E>),
}

type ResultOf<I, T> = Result<T, EngineFault<<I as EngineIo>::Error>>;

struct Transaction<'a, I> {
    io: &'a mut I,
    banks: Banks,
    owner: EngineOwner,
    selector_shadow: Option<u32>,
    readback: SelectorReadback,
}

impl<I: EngineIo> Transaction<'_, I> {
    fn verify(&mut self) -> ResultOf<I, ()> {
        let owner = self.io.verify_owner().map_err(EngineFault::Ownership)?;
        if owner.epoch != self.owner.epoch {
            return Err(EngineFault::EpochChanged);
        }
        if owner.report != self.owner.report {
            return Err(EngineFault::ReportChanged);
        }
        self.check_selector()
    }

    fn check_selector(&mut self) -> ResultOf<I, ()> {
        // Never carry predictions across a batch or a failed access.
        if let Some(expected) = self.selector_shadow.take() {
            let actual = self
                .io
                .read(self.banks.indexed_ports()[0])
                .map_err(EngineFault::Io)?;
            if actual != expected {
                self.readback = SelectorReadback::Live;
                return Err(EngineFault::SelectorChanged);
            }
        }
        Ok(())
    }

    fn read(&mut self, address: u32) -> ResultOf<I, u32> {
        if address == self.banks.indexed_ports()[0]
            && let Some(value) = self.selector_shadow
        {
            return Ok(value);
        }
        self.io.read(address).map_err(EngineFault::Io)
    }

    fn write(&mut self, address: u32, value: u32) -> ResultOf<I, ()> {
        let selector = address == self.banks.indexed_ports()[0];
        if selector {
            self.selector_shadow = None;
        } else {
            // Other register writes can change the engine state. Close
            // this shadow interval before the write, including resets.
            self.check_selector()?;
        }
        self.io.write(address, value).map_err(EngineFault::Io)?;
        if selector && self.readback.predicts(value) {
            self.selector_shadow = Some(value & !0x10);
        }
        Ok(())
    }

    fn change(&mut self, change: RegisterChange) -> ResultOf<I, ()> {
        let previous = self.read(change.address())?;
        self.write(change.address(), change.apply(previous))
    }

    fn changes(&mut self, changes: &[RegisterChange]) -> ResultOf<I, ()> {
        for &change in changes {
            self.change(change)?;
        }
        Ok(())
    }

    fn gates(&mut self, banks: Banks, enabled: bool) -> ResultOf<I, ()> {
        let [first, second, physical_a, physical_b] = banks.enable(enabled);
        // Read back each logical gate before allowing the paired write.
        // An unsuccessful or ambiguous transition must never create
        // the +4-set/+8-clear state through the next write.
        for change in [first, second] {
            self.change(change)?;
            if self.read(change.address())? & change.mask() != change.value() {
                return Err(EngineFault::Unavailable);
            }
        }
        self.changes(&[physical_a, physical_b])
    }

    fn bit(&mut self, address: u32, mask: u32, enabled: bool) -> ResultOf<I, ()> {
        self.change(RegisterChange::new(
            address,
            mask,
            if enabled { mask } else { 0 },
        ))
    }

    fn reset(&mut self) -> ResultOf<I, ()> {
        self.bit(RESET, RESET_MASK, true)?;
        self.bit(RESET, RESET_MASK, false)
    }

    fn candidate(&mut self, index: u8) -> ResultOf<I, FineDelayCandidate> {
        let [selector, data] = self.banks.indexed_ports();
        let mut words = [0; 5];
        for (word, entry) in (0..5).zip(&mut words) {
            let previous = self.read(selector)?;
            self.write(
                selector,
                candidate_selector(index, word, previous).ok_or(EngineFault::Input)?,
            )?;
            *entry = self.read(data)? & 0x3fff_ffff;
        }
        Ok(FineDelayCandidate::from_engine_words(words))
    }

    fn preflight(&mut self) -> ResultOf<I, ()> {
        self.verify()?;
        if self.read(self.banks.availability())? & (1 << 27) == 0
            || self.read(ENGINE_MODE)? & 1 != 0
        {
            return Err(EngineFault::Unavailable);
        }
        if self.read(Banks::BUSY_STATUS)? & BUSY_MASK != 0 {
            return Err(EngineFault::Busy);
        }
        Ok(())
    }

    fn prepare(&mut self, preparation: Preparation) -> ResultOf<I, ()> {
        // e0061302 enables both logical banks before e006239c enables the
        // selected bank again and selects the fine receive mode.
        for logical in 0..2 {
            self.gates(
                Banks::new(logical, self.banks.physical()).ok_or(EngineFault::Input)?,
                true,
            )?;
        }
        self.gates(self.banks, true)?;
        self.change(self.banks.receive_mode(3).ok_or(EngineFault::Input)?)?;
        self.changes(&preparation.initial_writes())
    }

    fn finish(&mut self, abort: bool) -> ResultOf<I, ()> {
        self.verify()?;
        if abort {
            // Recover the pulse and trigger fields if execution stopped
            // before the original per-stage reset/cleanup could run.
            self.reset()?;
            self.bit(self.banks.stage_control(), 3, false)?;
            self.bit(self.banks.indexed_ports()[0], 1, false)?;
        }
        if self.read(ENGINE_MODE)? & 1 != 0 {
            return Err(EngineFault::Unavailable);
        }
        // e0060a72 ordinary mode clears both bank enables then both modes.
        for logical in 0..2 {
            self.gates(
                Banks::new(logical, self.banks.physical()).ok_or(EngineFault::Input)?,
                false,
            )?;
        }
        for logical in 0..2 {
            self.change(
                Banks::new(logical, self.banks.physical())
                    .ok_or(EngineFault::Input)?
                    .receive_mode(0)
                    .ok_or(EngineFault::Input)?,
            )?;
        }
        self.verify()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Prepare,
    Coefficient,
    Pass,
    InitialPower,
    StageSelect,
    StageState,
    StageTrigger,
    Candidate,
    StageFinish,
    Finish,
    Done,
}

#[derive(Clone, Copy, Debug)]
struct Wait {
    remaining: u32,
    interval: u32,
}

impl Wait {
    const fn new(interval: u32) -> Self {
        Self {
            remaining: MAX_OPERATION_POLLS,
            interval,
        }
    }

    fn poll<I: CoefficientIo>(
        &mut self,
        io: &mut I,
        polls: &mut u32,
    ) -> Result<bool, EngineFault<I::Error>> {
        *polls = polls.checked_sub(1).ok_or(EngineFault::Timeout)?;
        self.remaining = self.remaining.checked_sub(1).ok_or(EngineFault::Timeout)?;
        let busy = io.busy()?;
        io.delay(self.interval);
        if !busy {
            Ok(true)
        } else if self.remaining == 0 {
            Err(EngineFault::Timeout)
        } else {
            Ok(false)
        }
    }
}

/// Exclusive access to the recovered coefficient selector and busy-poll
/// status.
///
/// This narrow interface does not confer ownership: its backend
/// must independently exclude other PHY writers for the entire program,
/// including between calls, and guard against reset or revocation on
/// every access. A successful write may still require physical readback.
pub trait CoefficientIo {
    /// Underlying physical access error.
    type Error;

    /// Read the indexed selector using the qualified readback semantics.
    ///
    /// # Errors
    /// Ownership or physical access failed.
    fn selector(&mut self) -> Result<u32, EngineFault<Self::Error>>;

    /// Write one original indexed selector command.
    ///
    /// # Errors
    /// Ownership or physical access failed; a failed write may have arrived.
    fn write_selector(&mut self, value: u32) -> Result<(), EngineFault<Self::Error>>;

    /// Sample the recovered nine-bit busy field.
    ///
    /// # Errors
    /// Ownership or physical access failed.
    fn busy(&mut self) -> Result<bool, EngineFault<Self::Error>>;

    /// Wait the recovered poll interval.
    fn delay(&mut self, microseconds: u32);
}

impl<I: EngineIo> CoefficientIo for Transaction<'_, I> {
    type Error = I::Error;

    fn selector(&mut self) -> ResultOf<I, u32> {
        self.read(self.banks.indexed_ports()[0])
    }

    fn write_selector(&mut self, value: u32) -> ResultOf<I, ()> {
        self.write(self.banks.indexed_ports()[0], value)
    }

    fn busy(&mut self) -> ResultOf<I, bool> {
        Ok(self.read(Banks::BUSY_STATUS)? & BUSY_MASK != 0)
    }

    fn delay(&mut self, microseconds: u32) {
        self.io.delay_us(microseconds);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UploadPhase {
    Select,
    Set,
    Clear,
    Done,
}

/// Bounded original coefficient-command and busy-poll sequence.
///
/// The caller supplies the original, geometry-appropriate command order
/// and retains exclusive PHY access across every step. Completion says
/// only that the supplied sequence was executed; no complete-image or
/// RAM residency certificate can be inferred from this primitive.
#[derive(Debug)]
#[must_use = "retain the coefficient sequence until completion or recovery"]
pub struct CoefficientSequence<S> {
    source: S,
    phase: UploadPhase,
    wait: Option<Wait>,
}

impl<S: Iterator<Item = Coefficient>> CoefficientSequence<S> {
    /// Execute a caller-supplied sequence of valid coefficient commands.
    #[must_use = "retain the sequence while the exclusive PHY is owned"]
    pub const fn new(source: S) -> Self {
        Self {
            source,
            phase: UploadPhase::Select,
            wait: None,
        }
    }

    // A caller may cancel without issuing another command only after
    // both busy polls and the clear strobe of the previous command.
    pub(crate) const fn between_commands(&self) -> bool {
        matches!(self.phase, UploadPhase::Select) && self.wait.is_none()
    }

    /// Advance one bounded original command or busy poll.
    ///
    /// Returns true once after the last clear poll. Any error permanently
    /// terminates the sequence; the physical access owner must recover
    /// from a possibly partial upload before releasing the PHY.
    ///
    /// # Errors
    /// Invalid command, ownership, access, exhausted polls, or termination.
    pub fn step<I: CoefficientIo>(
        &mut self,
        io: &mut I,
        polls: &mut u32,
    ) -> Result<bool, EngineFault<I::Error>> {
        let result = self.step_inner(io, polls);
        if result.is_err() {
            self.phase = UploadPhase::Done;
            self.wait = None;
        }
        result
    }

    fn step_inner<I: CoefficientIo>(
        &mut self,
        io: &mut I,
        polls: &mut u32,
    ) -> Result<bool, EngineFault<I::Error>> {
        if let Some(wait) = &mut self.wait {
            if wait.poll(io, polls)? {
                self.wait = None;
            }
            return Ok(false);
        }
        match self.phase {
            UploadPhase::Select => {
                let Some(coefficient) = self.source.next() else {
                    self.phase = UploadPhase::Done;
                    return Ok(true);
                };
                // Reject an out-of-field command before any physical access.
                if coefficient.value > 0x1fff || coefficient.index > 0xfff {
                    return Err(EngineFault::Input);
                }
                let previous = io.selector()?;
                io.write_selector(coefficient.selector_word(previous))?;
                self.phase = UploadPhase::Set;
            }
            UploadPhase::Set | UploadPhase::Clear => {
                let set = self.phase == UploadPhase::Set;
                let previous = io.selector()?;
                io.write_selector((previous & !1) | u32::from(set))?;
                self.wait = Some(Wait::new(2));
                self.phase = if set {
                    UploadPhase::Clear
                } else {
                    UploadPhase::Select
                };
            }
            UploadPhase::Done => return Err(EngineFault::Terminated),
        }
        Ok(false)
    }
}

/// Original bounded complete-image programming sequence, separate from
/// report-specific gain/noise/gate setup and estimation.
///
/// Completion names the commanded image, not its physical residency.
/// The caller must retain exclusive access across every step and handle
/// physical recovery on interruption; no route or ACK is changed here.
#[derive(Debug)]
#[must_use = "retain the original coefficient program until completion or recovery"]
pub struct CoefficientProgram {
    sequence: CoefficientSequence<CoefficientUpload>,
}

impl CoefficientProgram {
    /// Construct a full program from the recovered width/primary geometry.
    #[must_use = "program the exact geometry of the owned engine"]
    pub fn new(width: u8, primary: u8) -> Option<Self> {
        CoefficientUpload::new(width, primary).map(Self::from_upload)
    }

    const fn from_upload(upload: CoefficientUpload) -> Self {
        Self {
            sequence: CoefficientSequence::new(upload),
        }
    }

    /// The intended full image, not a physical residency witness.
    #[must_use = "distinguish the requested image from proven residency"]
    pub const fn image(&self) -> CoefficientImage {
        self.sequence.source.image()
    }

    /// Execute one bounded original operation or one busy poll.
    ///
    /// Share the total remaining poll budget with other operations in
    /// the owned transaction. Completion is returned once after the last
    /// clear poll. Any error permanently terminates the program.
    ///
    /// # Errors
    /// Invalid command, physical access, ownership, polls, or termination.
    pub fn step<I: CoefficientIo>(
        &mut self,
        io: &mut I,
        polls: &mut u32,
    ) -> Result<Option<CoefficientImage>, EngineFault<I::Error>> {
        if self.sequence.step(io, polls)? {
            Ok(Some(self.image()))
        } else {
            Ok(None)
        }
    }
}

/// Progress of an exclusive measurement transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EngineProgress {
    /// More bounded work is necessary; the same latch remains owned.
    Pending,
    /// All original measurement and cleanup operations completed.
    Complete(EngineMeasurement),
}

/// Resumable TOAE execution across short MMIO batches.
///
/// One work unit is a single status poll, one coefficient operation,
/// one candidate read, or one small fixed-size preparation/cleanup group.
/// The caller may restore PCI remaps and release host CPU exclusion between
/// batches, but must retain the exact PHY/report owner throughout.
///
/// A dropped pending transaction requires platform recovery; its history
/// cannot be reused. Call cancel while the original owner is still live.
#[must_use = "drive to completion or explicitly cancel before releasing the PHY"]
#[derive(Debug)]
pub struct EngineTransaction {
    owner: EngineOwner,
    preparation: Preparation,
    input: EngineInput,
    history: EngineHistory,
    phase: Phase,
    wait: Option<Wait>,
    polls: u32,
    coefficients: CoefficientProgram,
    pass: u8,
    stage: u8,
    candidate: u8,
    initial: u32,
    search: Option<FineSearch>,
    candidates: [FineDelayCandidate; 16],
    passes: [FineEstimate; 9],
    stages: u16,
    modified: bool,
}

impl EngineTransaction {
    /// Construct a transaction without touching hardware. The ordinary
    /// target path admits logical/physical zero and mode zero; the ROM
    /// reset dispatch for logical one is unresolved.
    ///
    /// # Errors
    /// Unsupported input or invalid/foreign residual history.
    pub fn new(
        owner: EngineOwner,
        input: EngineInput,
        mut history: EngineHistory,
        poll_budget: u32,
    ) -> Result<Self, EngineHistory> {
        if owner.epoch != history.epoch {
            history.residual = None;
            return Err(history);
        }
        let Some(preparation) = Preparation::new(input) else {
            return Err(history);
        };
        let Some(coefficients) = preparation.coefficients() else {
            return Err(history);
        };
        if input.banks.logical() != 0
            || input.banks.physical() != 0
            || input.mode != 0
            || history.residual.is_none()
            || poll_budget == 0
        {
            return Err(history);
        }
        Ok(Self {
            owner,
            preparation,
            input,
            history,
            phase: Phase::Prepare,
            wait: None,
            polls: poll_budget,
            coefficients: CoefficientProgram::from_upload(coefficients),
            pass: 0,
            stage: 0,
            candidate: 0,
            initial: 0,
            search: None,
            candidates: [FineDelayCandidate { delay: 0, power: 0 }; 16],
            passes: [FineEstimate::ZERO; 9],
            stages: 0,
            modified: false,
        })
    }

    const fn wait(&mut self, interval: u32, next: Phase) {
        self.wait = Some(Wait::new(interval));
        self.phase = next;
    }

    fn step<I: EngineIo>(&mut self, tx: &mut Transaction<'_, I>) -> ResultOf<I, ()> {
        if let Some(wait) = &mut self.wait {
            if wait.poll(tx, &mut self.polls)? {
                self.wait = None;
            }
            return Ok(());
        }
        let selector = tx.banks.indexed_ports()[0];
        let control = tx.banks.stage_control();
        match self.phase {
            Phase::Prepare => {
                let resident = tx.io.take_resident_coefficients(tx.banks);
                tx.preflight()?;
                // Even a failed first write may have reached hardware.
                self.modified = true;
                tx.prepare(self.preparation)?;
                self.phase = if resident == Some(self.coefficients.image()) {
                    Phase::Pass
                } else {
                    Phase::Coefficient
                };
            }
            Phase::Coefficient => {
                if self.coefficients.step(tx, &mut self.polls)?.is_some() {
                    self.phase = Phase::Pass;
                }
            }
            Phase::Pass => {
                tx.changes(
                    &self
                        .preparation
                        .pass_writes(self.pass)
                        .ok_or(EngineFault::Input)?,
                )?;
                tx.bit(control, 1, true)?;
                self.wait(2, Phase::InitialPower);
            }
            Phase::InitialPower => {
                self.initial = tx.read(tx.banks.strength_ports()[0])? & 0x3fff_ffff;
                tx.reset()?;
                tx.bit(control, 1, false)?;
                let gain = tx.read(tx.banks.strength_ports()[1])?;
                self.search = Some(
                    FineSearch::from_registers(self.input.mode, self.initial, gain)
                        .ok_or(EngineFault::Input)?,
                );
                self.stage = 0;
                self.phase = Phase::StageSelect;
            }
            Phase::StageSelect => {
                tx.bit(selector, 1, true)?;
                self.wait(2, Phase::StageState);
            }
            Phase::StageState => {
                let previous = tx.read(control)?;
                tx.write(control, self.stage_config()?.state_word(previous))?;
                self.wait(2, Phase::StageTrigger);
            }
            Phase::StageTrigger => {
                let config = self.stage_config()?;
                tx.write(tx.banks.phy_register(0x830a_5e8c), config.fft[0])?;
                tx.write(tx.banks.phy_register(0x830a_5e90), config.fft[1])?;
                tx.bit(control, 2, true)?;
                self.candidate = 0;
                self.wait(1, Phase::Candidate);
            }
            Phase::Candidate => {
                self.candidates[usize::from(self.candidate)] = tx.candidate(self.candidate)?;
                if self.candidate == self.stage {
                    self.phase = Phase::StageFinish;
                } else {
                    self.candidate += 1;
                }
            }
            Phase::StageFinish => self.finish_stage(tx)?,
            Phase::Finish | Phase::Done => return Err(EngineFault::Terminated),
        }
        Ok(())
    }

    fn finish_stage<I: EngineIo>(&mut self, tx: &mut Transaction<'_, I>) -> ResultOf<I, ()> {
        // e0061de4 returns before writing retained scratch at stage zero.
        if self.stage != 0 {
            self.history.residual = Some(tx.read(tx.banks.residual_base())? & 0x7_ffff);
        }
        let count = usize::from(self.stage) + 1;
        if self.candidates[..count]
            .iter()
            .all(|candidate| candidate.power == 0)
        {
            return Err(EngineFault::EmptySamples);
        }
        let search = self.search.as_mut().ok_or(EngineFault::Estimate)?;
        let result = search
            .advance(
                &self.candidates[..count],
                self.history.residual.ok_or(EngineFault::Input)?,
            )
            .ok_or(EngineFault::Estimate)?;
        tx.reset()?;
        tx.bit(tx.banks.stage_control(), 2, false)?;
        self.stages += 1;
        if result.continue_search {
            self.stage += 1;
            self.phase = Phase::StageSelect;
        } else {
            self.passes[usize::from(self.pass)] = search.estimate().ok_or(EngineFault::Estimate)?;
            self.pass += 1;
            self.phase = if self.pass == self.preparation.pass_count() {
                Phase::Finish
            } else {
                Phase::Pass
            };
        }
        Ok(())
    }

    fn stage_config<E>(&self) -> Result<StageConfig, EngineFault<E>> {
        let mut residual = [0; 16];
        residual[0] = self.history.residual.ok_or(EngineFault::Input)?;
        StageConfig::new(0, self.stage, self.initial, residual).ok_or(EngineFault::Input)
    }

    fn interrupt<I: EngineIo>(
        &mut self,
        tx: &mut Transaction<'_, I>,
        cause: EngineFault<I::Error>,
    ) -> EngineFailure<I::Error> {
        self.phase = Phase::Done;
        let lost = matches!(
            &cause,
            EngineFault::Ownership(_)
                | EngineFault::EpochChanged
                | EngineFault::ReportChanged
                | EngineFault::SelectorChanged
        );
        if !self.modified {
            if lost || matches!(&cause, EngineFault::Io(_)) {
                self.history.residual = None;
            }
            return EngineFailure::Rejected(cause);
        }
        tx.selector_shadow = None;
        tx.readback = SelectorReadback::Live;
        let cleanup = tx.finish(true);
        if lost || cleanup.is_err() {
            self.history.residual = None;
        }
        EngineFailure::Interrupted { cause, cleanup }
    }

    /// Advance a bounded number of work units. Every call revalidates the
    /// exact report identity before any access, including during a wait.
    /// No complete coefficient upload or long busy-poll loop runs in one
    /// indivisible unit. The IO backend also guards ownership on accesses.
    ///
    /// # Errors
    /// Rejected input, lost owner, access failure, timeout or failed cleanup.
    pub fn advance<I: EngineIo>(
        &mut self,
        io: &mut I,
        units: NonZeroU32,
    ) -> Result<EngineProgress, EngineFailure<I::Error>> {
        self.advance_inner(io, units, true)
    }

    fn advance_inner<I: EngineIo>(
        &mut self,
        io: &mut I,
        units: NonZeroU32,
        retain_on_finish: bool,
    ) -> Result<EngineProgress, EngineFailure<I::Error>> {
        if self.phase == Phase::Done {
            return Err(EngineFailure::Rejected(EngineFault::Terminated));
        }
        let readback = io.selector_readback();
        let mut tx = Transaction {
            io,
            banks: self.input.banks,
            owner: self.owner,
            selector_shadow: None,
            readback,
        };
        if let Err(cause) = tx.verify() {
            return Err(self.interrupt(&mut tx, cause));
        }
        for _ in 0..units.get() {
            if self.phase == Phase::Finish {
                let estimate = FineEstimate::average_passes(
                    self.input.paths,
                    &self.passes[..usize::from(self.pass)],
                )
                .ok_or(EngineFault::Estimate);
                let estimate = match estimate {
                    Ok(value) => value,
                    Err(cause) => return Err(self.interrupt(&mut tx, cause)),
                };
                self.phase = Phase::Done;
                if let Err(error) = tx.finish(false) {
                    self.history.residual = None;
                    return Err(EngineFailure::Cleanup(error));
                }
                if retain_on_finish {
                    tx.io
                        .retain_coefficients(tx.banks, self.coefficients.image());
                }
                return Ok(EngineProgress::Complete(EngineMeasurement {
                    estimate,
                    passes: self.pass,
                    stages: self.stages,
                }));
            }
            if let Err(cause) = self.step(&mut tx) {
                return Err(self.interrupt(&mut tx, cause));
            }
        }
        if let Err(cause) = tx.verify() {
            return Err(self.interrupt(&mut tx, cause));
        }
        Ok(EngineProgress::Pending)
    }

    /// Abort a pending transaction. The exact owner must still exist;
    /// never write cleanup to a different latch or boot.
    ///
    /// # Errors
    /// Ownership or register cleanup failed, requiring device recovery.
    pub fn cancel<I: EngineIo>(&mut self, io: &mut I) -> Result<(), EngineFault<I::Error>> {
        if self.phase == Phase::Done {
            return Err(EngineFault::Terminated);
        }
        self.phase = Phase::Done;
        let readback = io.selector_readback();
        let mut tx = Transaction {
            io,
            banks: self.input.banks,
            owner: self.owner,
            selector_shadow: None,
            readback,
        };
        let result = if self.modified {
            tx.finish(true)
        } else {
            tx.verify()
        };
        if result.is_err() {
            self.history.residual = None;
        }
        result
    }

    /// Recover residual history after a terminal result or cancellation.
    /// Pending destruction invalidates history; hardware recovery is required.
    #[must_use = "retain the history only for the same boot epoch"]
    pub fn into_history(mut self) -> EngineHistory {
        if self.phase != Phase::Done {
            self.history.residual = None;
        }
        self.history
    }
}

/// Original inputs captured under one retained physical report owner.
///
/// The platform must establish coherent latch, report/frame association,
/// bank ownership and table provenance before constructing this value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportInput {
    /// Original timing-report input.
    pub report: TimingInput,
    /// Coherent PHY input retained before acknowledging the latch.
    pub phy: PhyTimingInput,
    /// Physical PHY bank, independently supplied by the device owner.
    pub physical: u8,
    /// Raw front-end register words at the physical-bank-relative
    /// addresses from `Banks::front_end_ports`. On the admitted bank-zero
    /// path, the third is a second observation of PHY word six and must
    /// agree with the original coherent capture before any engine access.
    pub ancillary: [u32; 3],
    /// Correction table selected from the current device state.
    pub table: TableAdjustment,
    /// Retained bias before this report.
    pub bias: i32,
}

/// Completed native measurement, still belonging to the original latch.
///
/// This is prospective workspace data, not an ACK, calibrated observation
/// or peer-session commit. The owner must retire the exact report before
/// publishing the pair or carrying its bias into the next report.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportMeasurement {
    /// Exact owner whose measurement and cleanup completed.
    pub owner: EngineOwner,
    /// All original timing inputs, including raw PHY and table provenance.
    pub input: ReportInput,
    /// Measured fine correction and search statistics.
    pub measurement: EngineMeasurement,
    /// Prospective timestamp pair and next bias.
    pub correction: TimestampCorrection,
    /// Exact coefficient image used by this completed transaction.
    pub image: CoefficientImage,
    /// Prospective residual for diagnostic replay only, before retirement.
    pub residual: u32,
}

/// A measured report whose exact physical latch was retired.
///
/// The receipt is single-use and cannot be constructed from a copied
/// prospective measurement. It does not establish calibrated ranging
/// or independently prove peer-session identity.
#[derive(Debug)]
pub struct RetiredReport {
    measurement: ReportMeasurement,
    history: EngineHistory,
}

impl RetiredReport {
    /// Retired measurement and retained residual for the same verified epoch.
    #[must_use = "Retain the retired measurement and its original engine history"]
    pub const fn into_parts(self) -> (ReportMeasurement, EngineHistory) {
        (self.measurement, self.history)
    }
}

/// Failure to retire the report without guessing its physical identity.
#[derive(Debug, Eq, PartialEq)]
pub enum RetirementError<E> {
    /// No successful completed measurement exists.
    Incomplete,
    /// The owner could not establish successful physical acknowledgement.
    Acknowledge(E),
}

/// Bounded progress of the combined report transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReportProgress {
    /// Retain the same latch and continue.
    Pending,
    /// Engine cleanup completed; the platform still owns the latch.
    Complete(ReportMeasurement),
}

/// Bind engine preparation, measurement and correction to the same
/// original captured input. A native driver must not substitute a later
/// PHY snapshot or unrelated fine estimate after engine cleanup.
#[must_use = "drive to completion or explicitly cancel before releasing the PHY"]
#[derive(Debug)]
pub struct ReportTransaction {
    engine: EngineTransaction,
    input: ReportInput,
    completed: Option<ReportMeasurement>,
}

impl ReportTransaction {
    /// Decode the ordinary report path before any register modification.
    ///
    /// # Errors
    /// Unsupported input or invalid/foreign engine history.
    pub fn new(
        owner: EngineOwner,
        input: ReportInput,
        mut history: EngineHistory,
        poll_budget: u32,
    ) -> Result<Self, EngineHistory> {
        // Reject foreign boot history even if input decoding also fails.
        if owner.epoch != history.epoch {
            history.residual = None;
            return Err(history);
        }
        if input.report.input_ticks > COUNTER_MASK {
            return Err(history);
        }
        let [gain, retained, flags] = input.ancillary;
        let Some(decoded) = EngineInput::decode(
            input.report,
            input.phy,
            input.physical,
            gain,
            retained,
            flags,
        ) else {
            return Err(history);
        };
        let engine = EngineTransaction::new(owner, decoded, history, poll_budget)?;
        Ok(Self {
            engine,
            input,
            completed: None,
        })
    }

    /// Drive the same owned report through bounded estimator work.
    ///
    /// # Errors
    /// Ownership, engine, correction or cleanup failure.
    pub fn advance<I: EngineIo>(
        &mut self,
        io: &mut I,
        units: NonZeroU32,
    ) -> Result<ReportProgress, EngineFailure<I::Error>> {
        // A mistaken extra advance cannot destroy the completed
        // retirement receipt. The engine is already terminated.
        match self.engine.advance_inner(io, units, false)? {
            EngineProgress::Pending => Ok(ReportProgress::Pending),
            EngineProgress::Complete(measurement) => {
                let correction = TimestampCorrection::calculate(
                    self.input.report,
                    SecondLane::Ordinary(self.input.phy),
                    measurement.estimate,
                    self.input.table,
                    self.input.bias,
                )
                .ok_or(EngineFailure::Rejected(EngineFault::Input))?;
                let result = ReportMeasurement {
                    owner: self.engine.owner,
                    input: self.input,
                    measurement,
                    correction,
                    image: self.engine.coefficients.image(),
                    residual: self
                        .engine
                        .history
                        .residual
                        .ok_or(EngineFailure::Rejected(EngineFault::Input))?,
                };
                self.completed = Some(result);
                Ok(ReportProgress::Complete(result))
            }
        }
    }

    /// Consume the completed receipt and retire its exact physical latch.
    ///
    /// Incomplete retirement does not consume an active transaction:
    /// the original engine can still be advanced or explicitly cancelled.
    /// Once the completed receipt exists, an attempted ACK consumes it
    /// and its residual before touching hardware. An uncertain ACK cannot
    /// be retried, and only successful ACK returns reusable history.
    ///
    /// # Errors
    /// Incomplete or already retired measurement, or failed physical acknowledgement.
    pub fn retire<I: ReportIo>(
        &mut self,
        io: &mut I,
    ) -> Result<RetiredReport, RetirementError<I::Error>> {
        let measurement = self.completed.take().ok_or(RetirementError::Incomplete)?;
        let history = EngineHistory {
            epoch: self.engine.history.epoch,
            residual: self.engine.history.residual.take(),
        };
        io.acknowledge(measurement.owner)
            .map_err(RetirementError::Acknowledge)?;
        io.retain_coefficients(self.engine.input.banks, measurement.image);
        Ok(RetiredReport {
            measurement,
            history,
        })
    }

    /// Abort a pending engine before releasing the latch.
    /// A completed engine must instead retire its original latch; reject
    /// cancellation without consuming that receipt or touching hardware.
    ///
    /// # Errors
    /// Already terminated, or ownership or cleanup failed, requiring recovery.
    pub fn cancel<I: EngineIo>(&mut self, io: &mut I) -> Result<(), EngineFault<I::Error>> {
        self.engine.cancel(io)
    }

    /// Discard an unretired report, returning invalid history.
    ///
    /// The platform must explicitly recover any pending engine and latch.
    #[must_use = "an unretired report cannot establish residual history"]
    pub fn into_history(mut self) -> EngineHistory {
        self.engine.history.residual = None;
        self.engine.into_history()
    }
}

/// Execute the ordinary estimator with continuous exclusive access.
///
/// Platforms needing to release CPU exclusion/remap access between batches
/// use `EngineTransaction` directly. Neither API acknowledges the RX latch.
///
/// # Errors
/// Invalid input or ownership, register failure, timeout, invalid estimate,
/// or failed cleanup.
pub fn measure<I: EngineIo>(
    io: &mut I,
    input: EngineInput,
    history: &mut EngineHistory,
    poll_budget: u32,
) -> Result<EngineMeasurement, EngineFailure<I::Error>> {
    if history.residual.is_none() {
        return Err(EngineFailure::Rejected(EngineFault::Input));
    }
    let owner = match io.verify_owner() {
        Ok(owner) => owner,
        Err(error) => {
            history.residual = None;
            return Err(EngineFailure::Rejected(EngineFault::Ownership(error)));
        }
    };
    if owner.epoch != history.epoch {
        history.residual = None;
        return Err(EngineFailure::Rejected(EngineFault::EpochChanged));
    }
    let old = core::mem::replace(
        history,
        EngineHistory {
            epoch: owner.epoch,
            residual: None,
        },
    );
    let mut transaction = match EngineTransaction::new(owner, input, old, poll_budget) {
        Ok(tx) => tx,
        Err(old) => {
            *history = old;
            return Err(EngineFailure::Rejected(EngineFault::Input));
        }
    };
    // Continuous exclusive access does not release the report owner
    // between individual work units. The backend still guards each
    // read/write and the transaction's poll budget remains enforced.
    // Avoid re-running the full ownership receipt twice for every poll
    // or coefficient step as though each were a separate remap batch.
    let result = loop {
        match transaction.advance(io, NonZeroU32::MAX) {
            Ok(EngineProgress::Pending) => {}
            Ok(EngineProgress::Complete(result)) => break Ok(result),
            Err(error) => break Err(error),
        }
    };
    *history = transaction.into_history();
    result
}
