// SPDX-License-Identifier: GPL-2.0-only
//! CE interrupt and bottom-half ownership.
//!
//! The platform serializes this gate with interrupt delivery and work
//! completion. An IRQ is masked exactly once before scheduling its work.
//! Closing admission prevents a queued or running worker from re-enabling
//! the interrupt during teardown. Joining work is still an external
//! operation; neither a masked IRQ nor an empty software gate fences DMA.

use core::num::{NonZeroU32, NonZeroU64};

use crate::{
    ce_hw::PIPE_COUNT,
    ce_owner::Identity,
    ce_profile::{DISABLE_INTERRUPT, HOST},
    transport::BootIdentity,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    WrongBoot,
    Pipe,
    State,
    StaleWork,
    SerialExhausted,
    Inventory,
    AliasedLine,
}

/// Actual registered IRQs are initially disabled.
///
/// Operations are synchronous, using the platform's nonblocking mask API.
/// Never call a synchronizing IRQ disable while holding this gate.
pub trait Io {
    fn mask_nosync(&mut self, line: NonZeroU32);
    fn unmask(&mut self, line: NonZeroU32);
}

/// Exact Linux IRQ inventory, not CE pipe indices or MSI message data.
/// Wave 7 uses a separate direct or GIC MSI interrupt for each active
/// interrupt-driven CE pipe.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lines([Option<NonZeroU32>; PIPE_COUNT]);

impl Lines {
    /// # Errors
    /// Requires exactly the interrupt-driven pipes with distinct IRQ lines.
    pub fn new(lines: [Option<NonZeroU32>; PIPE_COUNT]) -> Result<Self, Error> {
        for (index, (profile, line)) in HOST.iter().zip(lines).enumerate() {
            let enabled = profile.flags & DISABLE_INTERRUPT == 0
                && (profile.source_entries != 0 || profile.destination_entries != 0);
            if enabled != line.is_some() {
                return Err(Error::Inventory);
            }
            if line.is_some() && lines[..index].contains(&line) {
                return Err(Error::AliasedLine);
            }
        }
        Ok(Self(lines))
    }

    #[must_use = "use the physical IRQ line assigned to this CE pipe"]
    pub fn line(&self, pipe: u8) -> Option<NonZeroU32> {
        self.0.get(usize::from(pipe)).copied().flatten()
    }

    pub fn iter(&self) -> impl Iterator<Item = NonZeroU32> + '_ {
        self.0.iter().flatten().copied()
    }
}

/// All IRQ lines are masked and this boot's gate cannot reopen.
/// This is not a callback-join or DMA-stop witness.
#[derive(Debug)]
pub struct Closed {
    boot: BootIdentity,
    lines: Lines,
}

impl Closed {
    #[must_use = "join only the closed boot's IRQ handlers"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    #[must_use = "synchronize every registered IRQ outside the gate lock"]
    pub const fn lines(&self) -> &Lines {
        &self.lines
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IrqState {
    Masked,
    Armed,
    Queued(NonZeroU64),
    Running(NonZeroU64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Pipe {
    PollOnly,
    Interrupt { line: NonZeroU32, state: IrqState },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Initial,
    Open,
    Closed,
}

/// How the adapter schedules the next bounded service pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Schedule {
    Immediate,
    Delayed,
}

/// A completed service pass either rearms the interrupt, retains its mask
/// for another pass, or leaves the pipe masked for recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Rearm,
    Continue(Schedule),
    Fault,
}

impl From<crate::ce_owner::Reaped> for Disposition {
    fn from(progress: crate::ce_owner::Reaped) -> Self {
        if progress.ready != 0 {
            Self::Continue(Schedule::Immediate)
        } else if progress.blocked != 0 {
            Self::Continue(Schedule::Delayed)
        } else {
            Self::Rearm
        }
    }
}

/// A unique scheduled bottom-half operation. The platform queues it while
/// holding the gate's serialization, or retains it for shutdown cancellation.
#[derive(Debug)]
#[must_use = "queue this bottom half or cancel it after closing admission"]
pub struct Queued {
    identity: Identity,
    serial: NonZeroU64,
    schedule: Schedule,
}

impl Queued {
    #[must_use = "route the work to its original CE pipe"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    #[must_use = "delay pointer-lag retries rather than busy-looping"]
    pub const fn schedule(&self) -> Schedule {
        self.schedule
    }
}

#[derive(Debug)]
pub struct WorkError<T> {
    pub reason: Error,
    pub work: T,
}

/// One currently executing bottom half. Complete under the same gate
/// serialization even if service failed or teardown began concurrently.
#[derive(Debug)]
#[must_use = "complete the bottom half before joining callbacks"]
pub struct Running(Queued);

impl Running {
    #[must_use = "service only the pipe owned by this work"]
    pub const fn identity(&self) -> Identity {
        self.0.identity
    }
}

#[derive(Debug)]
pub struct Gate {
    boot: BootIdentity,
    phase: Phase,
    pipes: [Pipe; PIPE_COUNT],
    serial: u64,
}

impl Gate {
    /// Construct before enabling any CE interrupt, after registration with
    /// the appropriate direct or hybrid MSI IRQ initially disabled.
    #[must_use = "retain the per-boot IRQ ownership gate"]
    pub fn new(boot: BootIdentity, lines: Lines) -> Self {
        Self {
            boot,
            phase: Phase::Initial,
            pipes: lines.0.map(|line| {
                line.map_or(Pipe::PollOnly, |line| Pipe::Interrupt {
                    line,
                    state: IrqState::Masked,
                })
            }),
            serial: 0,
        }
    }

    fn index(&self, identity: Identity) -> Result<usize, Error> {
        if identity.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let index = usize::from(identity.pipe);
        if index >= self.pipes.len() {
            return Err(Error::Pipe);
        }
        Ok(index)
    }

    fn work_index(&self, work: &Queued, expected: IrqState) -> Result<(usize, NonZeroU32), Error> {
        let index = self.index(work.identity)?;
        match self.pipes[index] {
            Pipe::Interrupt { line, state } if state == expected => Ok((index, line)),
            _ => Err(Error::StaleWork),
        }
    }

    /// Enable exactly the registered interrupt-driven pipes once.
    ///
    /// # Errors
    /// Rejects any restart of an existing boot's gate.
    pub fn start(&mut self, io: &mut impl Io) -> Result<(), Error> {
        if self.phase != Phase::Initial {
            return Err(Error::State);
        }
        self.phase = Phase::Open;
        for pipe in &mut self.pipes {
            if let Pipe::Interrupt { line, state } = pipe {
                *state = IrqState::Armed;
                io.unmask(*line);
            }
        }
        Ok(())
    }

    /// Claim one interrupt for deferred service. Duplicate interrupts are
    /// coalesced without increasing the Linux IRQ disable depth.
    ///
    /// # Errors
    /// Rejects stale boot, invalid pipe or exhausted work serials.
    pub fn interrupt(
        &mut self,
        identity: Identity,
        io: &mut impl Io,
    ) -> Result<Option<Queued>, Error> {
        let index = self.index(identity)?;
        let Pipe::Interrupt {
            line,
            state: IrqState::Armed,
        } = self.pipes[index]
        else {
            return Ok(None);
        };
        if self.phase != Phase::Open {
            return Ok(None);
        }
        let Some(serial) = self.serial.checked_add(1).and_then(NonZeroU64::new) else {
            self.pipes[index] = Pipe::Interrupt {
                line,
                state: IrqState::Masked,
            };
            io.mask_nosync(line);
            return Err(Error::SerialExhausted);
        };
        self.serial = serial.get();
        self.pipes[index] = Pipe::Interrupt {
            line,
            state: IrqState::Queued(serial),
        };
        io.mask_nosync(line);
        Ok(Some(Queued {
            identity,
            serial,
            schedule: Schedule::Immediate,
        }))
    }

    /// Begin the queued work, or discard it without touching DMA if the
    /// gate was closed while it was waiting.
    ///
    /// # Errors
    /// Rejects stale or mismatched work, retaining the ticket.
    pub fn begin(&mut self, queued: Queued) -> Result<Option<Running>, WorkError<Queued>> {
        let (index, line) = match self.work_index(&queued, IrqState::Queued(queued.serial)) {
            Ok(binding) => binding,
            Err(reason) => {
                return Err(WorkError {
                    reason,
                    work: queued,
                });
            }
        };
        if self.phase == Phase::Open {
            self.pipes[index] = Pipe::Interrupt {
                line,
                state: IrqState::Running(queued.serial),
            };
            Ok(Some(Running(queued)))
        } else {
            self.pipes[index] = Pipe::Interrupt {
                line,
                state: IrqState::Masked,
            };
            Ok(None)
        }
    }

    /// Finish a bounded service pass. If known work remains, keep the line
    /// masked and hand the same unique work owner back to the scheduler.
    /// No extra Linux IRQ disable depth is taken for continuation.
    ///
    /// # Errors
    /// Rejects stale or mismatched work, retaining the running owner.
    pub fn finish(
        &mut self,
        running: Running,
        disposition: Disposition,
        io: &mut impl Io,
    ) -> Result<Option<Queued>, WorkError<Running>> {
        let (index, line) = match self.work_index(&running.0, IrqState::Running(running.0.serial)) {
            Ok(binding) => binding,
            Err(reason) => {
                return Err(WorkError {
                    reason,
                    work: running,
                });
            }
        };
        let mut queued = running.0;
        let (state, next) = if self.phase == Phase::Open {
            match disposition {
                Disposition::Rearm => (IrqState::Armed, None),
                Disposition::Fault => (IrqState::Masked, None),
                Disposition::Continue(schedule) => {
                    queued.schedule = schedule;
                    (IrqState::Queued(queued.serial), Some(queued))
                }
            }
        } else {
            (IrqState::Masked, None)
        };
        self.pipes[index] = Pipe::Interrupt { line, state };
        if state == IrqState::Armed {
            io.unmask(line);
        }
        Ok(next)
    }

    /// Permanently close this boot's gate and mask only armed IRQs.
    ///
    /// Queued and running work retain their already-masked state.
    /// The returned exact IRQ inventory is used for external synchronization.
    pub fn close(&mut self, io: &mut impl Io) -> Closed {
        self.phase = Phase::Closed;
        let lines = self.pipes.each_mut().map(|pipe| {
            if let Pipe::Interrupt { line, state } = pipe {
                if *state == IrqState::Armed {
                    *state = IrqState::Masked;
                    io.mask_nosync(*line);
                }
                Some(*line)
            } else {
                None
            }
        });
        Closed {
            boot: self.boot,
            lines: Lines(lines),
        }
    }

    /// Retire a queued ticket only after the actual work cancellation
    /// guarantees it cannot begin. Running work must complete instead.
    ///
    /// # Errors
    /// Requires closed admission and the exact still-queued operation.
    pub fn cancel(&mut self, queued: Queued) -> Result<(), WorkError<Queued>> {
        let (index, line) = match self.work_index(&queued, IrqState::Queued(queued.serial)) {
            Ok(binding) => binding,
            Err(reason) => {
                return Err(WorkError {
                    reason,
                    work: queued,
                });
            }
        };
        if self.phase != Phase::Closed {
            return Err(WorkError {
                reason: Error::State,
                work: queued,
            });
        }
        self.pipes[index] = Pipe::Interrupt {
            line,
            state: IrqState::Masked,
        };
        Ok(())
    }

    #[must_use = "confirm closure before joining hardware callbacks"]
    pub const fn is_closed(&self) -> bool {
        matches!(self.phase, Phase::Closed)
    }

    /// True only when the old IRQ gate is closed and all tracked work has
    /// returned. The adapter must independently synchronize IRQ delivery,
    /// join timers and other callbacks, and establish DMA quiescence.
    #[must_use = "verify the software CE work is retired before freeing resources"]
    pub fn drained(&self) -> bool {
        self.phase == Phase::Closed
            && self.pipes.iter().all(|pipe| {
                matches!(
                    pipe,
                    Pipe::PollOnly
                        | Pipe::Interrupt {
                            state: IrqState::Masked,
                            ..
                        }
                )
            })
    }

    /// Interrupt-disabled TX (CE4 on Wave 7) is serviced by polling
    /// while the transport is open, never after closing admission.
    ///
    /// # Errors
    /// Rejects wrong boot and invalid pipe.
    pub fn poll_tx(&self, identity: Identity) -> Result<bool, Error> {
        let index = self.index(identity)?;
        Ok(self.phase == Phase::Open
            && self.pipes[index] == Pipe::PollOnly
            && HOST[index].source_entries != 0)
    }
}
