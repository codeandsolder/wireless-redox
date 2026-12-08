// SPDX-License-Identifier: GPL-2.0-only
//! Ordered, bounded TOAE measurement on an independently owned PHY.

use super::{Banks, EngineInput, Preparation, RegisterChange, StageConfig, candidate_selector};
use crate::{
    ftm::fine::{FineDelayCandidate, FineEstimate, FineSearch},
    session::Epoch,
};

const RESET: u32 = 0x830a_5bc4;
const RESET_MASK: u32 = 1 << 17;
const ENGINE_MODE: u32 = 0x830a_481c;
const BUSY_MASK: u32 = 0x1ff;
const MAX_OPERATION_POLLS: u32 = 0xfa00;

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

    /// Verify that the exact original report is owned and return its boot epoch.
    ///
    /// # Errors
    /// The latch, route, power state or ownership epoch is no longer valid.
    fn verify_owner(&mut self) -> Result<Epoch, Self::Error>;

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
    /// Physical register access failed.
    Io(E),
    /// A busy-poll operation or the whole transaction exhausted its budget.
    Timeout,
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
    epoch: Epoch,
    polls: u32,
}

impl<I: EngineIo> Transaction<'_, I> {
    fn verify(&mut self) -> ResultOf<I, ()> {
        let epoch = self.io.verify_owner().map_err(EngineFault::Ownership)?;
        if epoch != self.epoch {
            return Err(EngineFault::EpochChanged);
        }
        Ok(())
    }

    fn read(&mut self, address: u32) -> ResultOf<I, u32> {
        self.io.read(address).map_err(EngineFault::Io)
    }

    fn write(&mut self, address: u32, value: u32) -> ResultOf<I, ()> {
        self.io.write(address, value).map_err(EngineFault::Io)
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

    fn poll(&mut self, interval: u32) -> ResultOf<I, ()> {
        for _ in 0..MAX_OPERATION_POLLS {
            self.polls = self.polls.checked_sub(1).ok_or(EngineFault::Timeout)?;
            let busy = self.read(Banks::BUSY_STATUS)? & BUSY_MASK != 0;
            self.io.delay_us(interval);
            if !busy {
                return Ok(());
            }
        }
        Err(EngineFault::Timeout)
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

    fn pulse_selector(&mut self, enabled: bool) -> ResultOf<I, ()> {
        self.bit(self.banks.indexed_ports()[0], 1, enabled)?;
        self.poll(2)
    }

    fn initial_power(&mut self) -> ResultOf<I, u32> {
        let control = self.banks.stage_control();
        self.bit(control, 1, true)?;
        self.poll(2)?;
        let initial = self.read(self.banks.strength_ports()[0])? & 0x3fff_ffff;
        self.reset()?;
        self.bit(control, 1, false)?;
        Ok(initial)
    }

    fn start_stage(&mut self, stage: StageConfig) -> ResultOf<I, ()> {
        self.pulse_selector(true)?;
        let control = self.banks.stage_control();
        let previous = self.read(control)?;
        self.write(control, stage.state_word(previous))?;
        self.poll(2)?;
        self.write(self.banks.phy_register(0x830a_5e8c), stage.fft[0])?;
        self.write(self.banks.phy_register(0x830a_5e90), stage.fft[1])?;
        self.bit(control, 2, true)?;
        self.poll(1)
    }

    fn candidate(&mut self, index: u8) -> ResultOf<I, FineDelayCandidate> {
        let [selector, data] = self.banks.indexed_ports();
        let mut words = [0; 5];
        for (word, entry) in (0..5).zip(&mut words) {
            self.write(
                selector,
                candidate_selector(index, word).ok_or(EngineFault::Input)?,
            )?;
            *entry = self.read(data)? & 0x3fff_ffff;
        }
        Ok(FineDelayCandidate::from_engine_words(words))
    }

    fn pass(&mut self, history: &mut EngineHistory, mode: u8) -> ResultOf<I, (FineEstimate, u8)> {
        let initial = self.initial_power()?;
        let gain = self.read(self.banks.strength_ports()[1])?;
        let mut search =
            FineSearch::from_registers(mode, initial, gain).ok_or(EngineFault::Input)?;
        let mut candidates = [FineDelayCandidate { delay: 0, power: 0 }; 16];
        for stage in 0..16_u8 {
            self.verify()?;
            let mut residual = [0; 16];
            residual[0] = history.residual.ok_or(EngineFault::Input)?;
            self.start_stage(
                StageConfig::new(0, stage, initial, residual).ok_or(EngineFault::Input)?,
            )?;
            let count = usize::from(stage) + 1;
            for (index, candidate) in (0..=stage).zip(&mut candidates[..count]) {
                *candidate = self.candidate(index)?;
            }
            // e0061de4 returns before writing the retained scratch at
            // stage zero. The first subsequent stage uses old history.
            if stage != 0 {
                history.residual = Some(self.read(self.banks.residual_base())? & 0x7_ffff);
            }
            let result = search
                .advance(
                    &candidates[..count],
                    history.residual.ok_or(EngineFault::Input)?,
                )
                .ok_or(EngineFault::Estimate)?;
            self.reset()?;
            self.bit(self.banks.stage_control(), 2, false)?;
            if !result.continue_search {
                return Ok((search.estimate().ok_or(EngineFault::Estimate)?, stage + 1));
            }
        }
        Err(EngineFault::Estimate)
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

    fn run(
        &mut self,
        preparation: Preparation,
        input: EngineInput,
        history: &mut EngineHistory,
    ) -> ResultOf<I, EngineMeasurement> {
        // e0061302 enables both logical banks before e006239c enables the
        // selected bank again and selects the fine receive mode.
        for logical in 0..2 {
            self.changes(
                &Banks::new(logical, self.banks.physical())
                    .ok_or(EngineFault::Input)?
                    .enable(true),
            )?;
        }
        self.changes(&self.banks.enable(true))?;
        self.change(self.banks.receive_mode(3).ok_or(EngineFault::Input)?)?;
        self.changes(&preparation.initial_writes())?;
        let selector = self.banks.indexed_ports()[0];
        for coefficient in preparation.coefficients().ok_or(EngineFault::Input)? {
            self.write(selector, coefficient.selector_word())?;
            self.pulse_selector(true)?;
            self.pulse_selector(false)?;
        }
        let mut passes = [FineEstimate::ZERO; 9];
        let mut stages = 0_u16;
        for index in 0..preparation.pass_count() {
            self.verify()?;
            self.changes(&preparation.pass_writes(index).ok_or(EngineFault::Input)?)?;
            let (estimate, count) = self.pass(history, input.mode)?;
            passes[usize::from(index)] = estimate;
            stages += u16::from(count);
        }
        let passes = &passes[..usize::from(preparation.pass_count())];
        Ok(EngineMeasurement {
            estimate: FineEstimate::average_passes(input.paths, passes)
                .ok_or(EngineFault::Estimate)?,
            passes: preparation.pass_count(),
            stages,
        })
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
            self.changes(
                &Banks::new(logical, self.banks.physical())
                    .ok_or(EngineFault::Input)?
                    .enable(false),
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

/// Execute the original ordinary fine measurement under a live latch owner.
///
/// The current target's CPU path uses logical/physical zero and algorithm
/// zero; the ROM reset dispatch for logical one is unresolved. Pure plans
/// remain available for other original table domains. The poll budget is a
/// total bound in addition to the per-operation limit.
///
/// Successful cleanup follows e0060a72 but deliberately leaves the RMAC
/// acknowledgement to the caller, which must correlate the output with
/// the report before releasing it. Coefficients and configuration data
/// remain in the engine, as in the original teardown.
///
/// # Errors
/// Invalid input or ownership, register failure, timeout, invalid estimate,
/// or failed cleanup. A cleanup failure requires device recovery; history
/// is invalidated and no valid measurement is returned.
pub fn measure<I: EngineIo>(
    io: &mut I,
    input: EngineInput,
    history: &mut EngineHistory,
    poll_budget: u32,
) -> Result<EngineMeasurement, EngineFailure<I::Error>> {
    let rejected = || EngineFailure::Rejected(EngineFault::Input);
    let preparation = Preparation::new(input).ok_or_else(rejected)?;
    if input.banks.logical() != 0
        || input.banks.physical() != 0
        || input.mode != 0
        || history.residual.is_none()
        || poll_budget == 0
    {
        return Err(rejected());
    }
    let mut transaction = Transaction {
        io,
        banks: input.banks,
        epoch: history.epoch,
        polls: poll_budget,
    };
    if let Err(error) = transaction.preflight() {
        if matches!(
            &error,
            EngineFault::Ownership(_) | EngineFault::Io(_) | EngineFault::EpochChanged
        ) {
            history.residual = None;
        }
        return Err(EngineFailure::Rejected(error));
    }
    match transaction.run(preparation, input, history) {
        Ok(measurement) => match transaction.finish(false) {
            Ok(()) => Ok(measurement),
            Err(error) => {
                history.residual = None;
                Err(EngineFailure::Cleanup(error))
            }
        },
        Err(cause) => {
            let cleanup = transaction.finish(true);
            if cleanup.is_err()
                || matches!(
                    &cause,
                    EngineFault::Ownership(_) | EngineFault::EpochChanged
                )
            {
                history.residual = None;
            }
            Err(EngineFailure::Interrupted { cause, cleanup })
        }
    }
}
