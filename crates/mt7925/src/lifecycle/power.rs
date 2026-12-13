// SPDX-License-Identifier: GPL-2.0-only
//! Reversible power transitions over the original native and upper owners.
//!
//! The platform, not this state machine, establishes the physical HIF,
//! IRQ, DMA and firmware retention proofs. No transition retires a graph.

/// Last completed power boundary of the retained entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    /// Native transport and upper admission are awake.
    Awake,
    /// Original graph suspended; no new publication.
    Sleeping,
    /// Native suspension may have changed hardware; wake or roll back it.
    Waking,
    /// Original native transport is awake; restore remaining upper owners.
    RestoringUpper,
}

/// Exact failed operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    /// Quiesce upper producers while the original transport is still open.
    PauseUpper,
    /// Close native entry and suspend the physical transport.
    SuspendNative,
    /// Restore the original native transport and entry admission.
    ResumeNative,
    /// Restore upper callbacks before reopening external admission.
    ResumeUpper,
}

/// Original stage and platform error.
#[derive(Debug, Eq, PartialEq)]
pub struct Step<E> {
    /// Failing boundary.
    pub stage: Stage,
    /// Original error, retained even if rollback also fails.
    pub error: E,
}

/// Power transition failure, including independent rollback outcome.
#[derive(Debug, Eq, PartialEq)]
pub enum Failure<E> {
    /// Wrong phase for a new suspend request.
    State(State),
    /// Resume could not complete its current boundary.
    Resume(Step<E>),
    /// Suspend failed. Rollback failure retains the pending wake phase.
    Suspend {
        /// Original suspend failure.
        original: Step<E>,
        /// Failure restoring the original awake graph, if any.
        rollback: Option<Step<E>>,
    },
}

/// Platform operations over one retained entry, serialized by the bus.
pub trait Platform {
    /// Original operation error.
    type Error;

    /// Close external admission and join every upper producer while
    /// the native transport is still live.
    ///
    /// # Errors
    /// Retain the exact partial pause; `resume_upper` must undo it.
    fn pause_upper(&mut self) -> Result<(), Self::Error>;

    /// Close native entry and perform the qualified physical suspend.
    ///
    /// # Errors
    /// Keep all hardware ownership and the exact native power state.
    fn suspend_native(&mut self) -> Result<(), Self::Error>;

    /// Restore the original native transport after suspend or partial
    /// failure; reopen native entry only after physical readiness.
    /// An already-awake original transport needs no new HIF transaction.
    ///
    /// # Errors
    /// Preserve the original native state, including unrecoverable faults.
    fn resume_native(&mut self) -> Result<(), Self::Error>;

    /// Reopen original internal producers and finally external admission.
    /// Retry after partial restoration without duplicating ownership.
    ///
    /// # Errors
    /// Some original upper boundary could not be restored.
    fn resume_upper(&mut self) -> Result<(), Self::Error>;
}

/// Serialized power transaction; retain this alongside the bus entry.
#[derive(Debug)]
pub struct Owner {
    state: State,
}

impl Default for Owner {
    fn default() -> Self {
        Self::new()
    }
}

impl Owner {
    /// Awake, original entry.
    #[must_use = "retain the initial power lifecycle owner"]
    pub const fn new() -> Self {
        Self {
            state: State::Awake,
        }
    }

    /// Last completed power boundary.
    #[must_use = "inspect the actual power lifecycle state"]
    pub const fn state(&self) -> State {
        self.state
    }

    fn restore<P: Platform>(&mut self, platform: &mut P) -> Result<(), Step<P::Error>> {
        if matches!(self.state, State::Sleeping | State::Waking) {
            self.state = State::Waking;
            platform.resume_native().map_err(|error| Step {
                stage: Stage::ResumeNative,
                error,
            })?;
            self.state = State::RestoringUpper;
        }
        if self.state == State::RestoringUpper {
            platform.resume_upper().map_err(|error| Step {
                stage: Stage::ResumeUpper,
                error,
            })?;
            self.state = State::Awake;
        }
        Ok(())
    }

    /// Suspend, or synchronously attempt to restore the original entry
    /// before returning a failed suspend to the bus power core.
    ///
    /// # Errors
    /// Wrong phase or original suspend error, with independent rollback.
    pub fn suspend<P: Platform>(&mut self, platform: &mut P) -> Result<(), Failure<P::Error>> {
        if self.state != State::Awake {
            return Err(Failure::State(self.state));
        }
        self.state = State::RestoringUpper;
        let result = platform
            .pause_upper()
            .map_err(|error| Step {
                stage: Stage::PauseUpper,
                error,
            })
            .and_then(|()| {
                self.state = State::Waking;
                platform.suspend_native().map_err(|error| Step {
                    stage: Stage::SuspendNative,
                    error,
                })
            });
        match result {
            Ok(()) => {
                self.state = State::Sleeping;
                Ok(())
            }
            Err(original) => Err(Failure::Suspend {
                original,
                rollback: self.restore(platform).err(),
            }),
        }
    }

    /// Restore a sleeping or partially restored entry. Retry only the
    /// remaining boundary. An already-awake entry needs no operation.
    ///
    /// # Errors
    /// Native or upper restoration failed; the original phase remains.
    pub fn resume<P: Platform>(&mut self, platform: &mut P) -> Result<(), Failure<P::Error>> {
        self.restore(platform).map_err(Failure::Resume)
    }
}
