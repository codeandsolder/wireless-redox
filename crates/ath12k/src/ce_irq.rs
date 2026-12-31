// SPDX-License-Identifier: GPL-2.0-only
//! CE interrupt and bottom-half ownership.
//!
//! The platform serializes this gate with interrupt delivery and work
//! completion. An IRQ is masked exactly once before scheduling all its pipes.
//! Closing admission prevents a queued or running worker from re-enabling
//! the interrupt during teardown. Joining work is still an external
//! operation; neither a masked IRQ nor an empty software gate fences DMA.

use core::num::{NonZeroU32, NonZeroU64};

pub mod direct;

use crate::{
    ce_hw::PIPE_COUNT,
    ce_owner::Identity,
    ce_profile::{DISABLE_INTERRUPT, HOST},
    transport::BootIdentity,
};

/// Invalid interrupt inventory or bottom-half ownership transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Work belongs to another firmware boot.
    WrongBoot,
    /// CE pipe index or interrupt mode is unsupported.
    Pipe,
    /// Gate or pipe is not in the required state.
    State,
    /// Work ticket does not match the queued or running operation.
    StaleWork,
    /// Work serial cannot advance without wrapping.
    SerialExhausted,
    /// Registered interrupt inventory differs from the active CE profile.
    Inventory,
    /// Distinct allocated vectors alias a physical IRQ.
    AliasedLine,
    /// Interrupt does not belong to this device inventory.
    UnknownLine,
}

/// Actual registered IRQs are initially disabled.
///
/// Operations are synchronous, using the platform's nonblocking mask API.
/// Never call a synchronizing IRQ disable while holding this gate.
pub trait Io {
    /// Mask one physical IRQ without waiting for its current callback.
    fn mask_nosync(&mut self, line: NonZeroU32);
    /// Reenable a previously masked physical IRQ.
    fn unmask(&mut self, line: NonZeroU32);
}

/// Number of GIC MSI vectors reserved for CE in the hybrid profile.
pub const HYBRID_VECTORS: usize = 5;

/// Exact Linux IRQ inventory, not CE pipe indices or MSI message data.
/// Direct AHB lines are distinct; hybrid CE pipes share five vectors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lines([Option<NonZeroU32>; PIPE_COUNT]);

const fn enabled(index: usize) -> bool {
    let profile = HOST[index];
    profile.flags & DISABLE_INTERRUPT == 0
        && (profile.source_entries != 0 || profile.destination_entries != 0)
}

impl Lines {
    /// # Errors
    /// Requires exactly the interrupt-driven pipes with distinct IRQ lines.
    pub fn direct(lines: [Option<NonZeroU32>; PIPE_COUNT]) -> Result<Self, Error> {
        for (index, line) in lines.iter().enumerate() {
            if enabled(index) != line.is_some() {
                return Err(Error::Inventory);
            }
            if line.is_some() && lines[..index].contains(line) {
                return Err(Error::AliasedLine);
            }
        }
        Ok(Self(lines))
    }

    /// Assign enabled pipes in CE index order, wrapping over the actual five
    /// vectors as in the Wave 7 hybrid allocation (CE0 and CE9 share one).
    /// # Errors
    /// Distinct vector allocations may not alias the same Linux IRQ.
    pub fn hybrid(vectors: [NonZeroU32; HYBRID_VECTORS]) -> Result<Self, Error> {
        for (index, vector) in vectors.iter().enumerate() {
            if vectors[..index].contains(vector) {
                return Err(Error::AliasedLine);
            }
        }
        let mut next = 0;
        Ok(Self(core::array::from_fn(|index| {
            enabled(index).then(|| {
                let line = vectors[next % HYBRID_VECTORS];
                next += 1;
                line
            })
        })))
    }

    /// Registered physical interrupt for the specified CE pipe.
    #[must_use = "use the physical IRQ line assigned to this CE pipe"]
    pub fn line(&self, pipe: u8) -> Option<NonZeroU32> {
        self.0.get(usize::from(pipe)).copied().flatten()
    }

    /// Iterate each unique physical IRQ exactly once, in CE order.
    pub fn iter(&self) -> impl Iterator<Item = NonZeroU32> + '_ {
        self.0.iter().enumerate().filter_map(|(index, line)| {
            if self.0[..index].contains(line) {
                None
            } else {
                *line
            }
        })
    }

    /// Iterate all pipes attached to the supplied physical IRQ.
    pub fn pipes(&self, irq: NonZeroU32) -> impl Iterator<Item = u8> + '_ {
        (0u8..)
            .zip(self.0)
            .filter_map(move |(pipe, line)| (line == Some(irq)).then_some(pipe))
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
    /// Boot whose interrupt gate was permanently closed.
    #[must_use = "join only the closed boot's IRQ handlers"]
    pub const fn boot(&self) -> BootIdentity {
        self.boot
    }

    /// Complete physical IRQ inventory requiring callback synchronization.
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
struct Pipe {
    line: Option<NonZeroU32>,
    active: bool,
    state: IrqState,
    retrigger: bool,
}

impl Pipe {
    const fn poll_only(self) -> bool {
        self.active && self.line.is_none()
    }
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
    /// Schedule a further service pass without a delay.
    Immediate,
    /// Schedule a delayed pass after a temporarily blocked owner.
    Delayed,
}

/// A completed service pass either rearms the interrupt, retains its mask
/// for another pass, or leaves the pipe masked for recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    /// Rearm the physical IRQ after completing the service pass.
    Rearm,
    /// Retain masking while scheduling another bounded service pass.
    Continue(Schedule),
    /// Keep the pipe masked and request recovery.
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
    /// Original physical boot and CE pipe of the work ticket.
    #[must_use = "route the work to its original CE pipe"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// Requested immediate or delayed scheduling mode.
    #[must_use = "delay pointer-lag retries rather than busy-looping"]
    pub const fn schedule(&self) -> Schedule {
        self.schedule
    }
}

/// Rejected bottom-half transition retaining the work owner.
#[derive(Debug)]
pub struct WorkError<T> {
    /// Reason the work transition failed.
    pub reason: Error,
    /// Original queued or running work returned intact.
    pub work: T,
}

/// One currently executing bottom half. Complete under the same gate
/// serialization even if service failed or teardown began concurrently.
#[derive(Debug)]
#[must_use = "complete the bottom half before joining callbacks"]
pub struct Running(Queued);

impl Running {
    /// Original physical boot and CE pipe of the running work.
    #[must_use = "service only the pipe owned by this work"]
    pub const fn identity(&self) -> Identity {
        self.0.identity
    }
}

/// Exclusive interrupt and bottom-half ownership gate for one CE boot.
#[derive(Debug)]
pub struct Gate {
    boot: BootIdentity,
    phase: Phase,
    pipes: [Pipe; PIPE_COUNT],
    serial: u64,
    lines: Lines,
    masked: [bool; PIPE_COUNT],
}

/// All pipe work owners claimed by one physical interrupt.
pub type Batch = [Option<Queued>; PIPE_COUNT];

impl Gate {
    /// Construct before enabling any CE interrupt, after registration with
    /// the appropriate direct or hybrid MSI IRQ initially disabled.
    #[must_use = "retain the per-boot IRQ ownership gate"]
    pub fn new(boot: BootIdentity, lines: Lines) -> Self {
        Self {
            boot,
            phase: Phase::Initial,
            pipes: core::array::from_fn(|index| Pipe {
                line: lines.0[index],
                active: lines.0[index].is_some() || HOST[index].source_entries != 0,
                state: IrqState::Masked,
                retrigger: false,
            }),
            serial: 0,
            lines,
            masked: [true; PIPE_COUNT],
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

    fn work_index(&self, work: &Queued, expected: IrqState) -> Result<usize, Error> {
        let index = self.index(work.identity)?;
        if self.pipes[index].active && self.pipes[index].state == expected {
            Ok(index)
        } else {
            Err(Error::StaleWork)
        }
    }

    fn reconcile(&mut self, irq: NonZeroU32, io: &mut impl Io) {
        let Some(first) = self.lines.pipes(irq).next() else {
            return;
        };
        let next = self.phase != Phase::Open
            || self
                .lines
                .pipes(irq)
                .any(|pipe| self.pipes[usize::from(pipe)].state != IrqState::Armed);
        let masked = &mut self.masked[usize::from(first)];
        if *masked != next {
            if next {
                io.mask_nosync(irq);
            } else {
                io.unmask(irq);
            }
            *masked = next;
        }
    }

    fn reconcile_all(&mut self, io: &mut impl Io) {
        let lines = self.lines;
        for irq in lines.iter() {
            self.reconcile(irq, io);
        }
    }

    /// Open all service lanes and enable each physical IRQ once.
    ///
    /// # Errors
    /// Rejects any restart of an existing boot's gate.
    pub fn start(&mut self, io: &mut impl Io) -> Result<(), Error> {
        if self.phase != Phase::Initial {
            return Err(Error::State);
        }
        self.phase = Phase::Open;
        for pipe in &mut self.pipes {
            if pipe.active {
                pipe.state = IrqState::Armed;
            }
        }
        self.reconcile_all(io);
        Ok(())
    }

    /// Claim every pipe on a physical interrupt line. A new snapshot is
    /// required for idle siblings; a running sibling records a retrigger.
    /// The caller schedules each returned ticket under the same gate lock.
    /// # Errors
    /// Rejects stale boot, unknown line or exhausted work serials.
    pub fn interrupt(
        &mut self,
        boot: BootIdentity,
        irq: NonZeroU32,
        io: &mut impl Io,
    ) -> Result<Batch, Error> {
        if self.boot != boot {
            return Err(Error::WrongBoot);
        }
        let lines = self.lines;
        let mut batch = [const { None }; PIPE_COUNT];
        if lines.pipes(irq).next().is_none() {
            return Err(Error::UnknownLine);
        }
        if self.phase != Phase::Open
            || lines
                .pipes(irq)
                .any(|pipe| self.pipes[usize::from(pipe)].state == IrqState::Masked)
        {
            return Ok(batch);
        }
        let count = u64::try_from(
            lines
                .pipes(irq)
                .filter(|&pipe| self.pipes[usize::from(pipe)].state == IrqState::Armed)
                .count(),
        )
        .map_err(|_| Error::SerialExhausted)?;
        if self.serial.checked_add(count).is_none() {
            for pipe in lines.pipes(irq) {
                if self.pipes[usize::from(pipe)].state == IrqState::Armed {
                    self.pipes[usize::from(pipe)].state = IrqState::Masked;
                }
            }
            self.reconcile(irq, io);
            return Err(Error::SerialExhausted);
        }
        for pipe in lines.pipes(irq) {
            let index = usize::from(pipe);
            if matches!(self.pipes[index].state, IrqState::Running(_)) {
                self.pipes[index].retrigger = true;
            }
            if self.pipes[index].state == IrqState::Armed {
                batch[index] =
                    Some(self.queue(index, Identity { boot, pipe }, Schedule::Immediate)?);
            }
        }
        self.reconcile(irq, io);
        Ok(batch)
    }

    /// Request deferred service for an interrupt-disabled TX pipe.
    ///
    /// A trigger while running requires another snapshot even if that pass
    /// saw no remaining completions. A queued trigger is already covered by
    /// its forthcoming snapshot. No physical IRQ operation is performed.
    ///
    /// # Errors
    /// Rejects stale boot, invalid pipe or exhausted work serials.
    pub fn request_poll(
        &mut self,
        identity: Identity,
        schedule: Schedule,
    ) -> Result<Option<Queued>, Error> {
        let index = self.index(identity)?;
        let pipe = &mut self.pipes[index];
        if !pipe.poll_only() || self.phase != Phase::Open {
            return Ok(None);
        }
        if matches!(pipe.state, IrqState::Running(_)) {
            pipe.retrigger = true;
            return Ok(None);
        }
        if pipe.state != IrqState::Armed {
            return Ok(None);
        }
        self.queue(index, identity, schedule).map(Some)
    }

    fn queue(
        &mut self,
        index: usize,
        identity: Identity,
        schedule: Schedule,
    ) -> Result<Queued, Error> {
        let pipe = &mut self.pipes[index];
        let Some(serial) = self.serial.checked_add(1).and_then(NonZeroU64::new) else {
            pipe.state = IrqState::Masked;
            return Err(Error::SerialExhausted);
        };
        self.serial = serial.get();
        pipe.state = IrqState::Queued(serial);
        Ok(Queued {
            identity,
            serial,
            schedule,
        })
    }

    /// Begin the queued work, or discard it without touching DMA if the
    /// gate was closed while it was waiting.
    ///
    /// # Errors
    /// Rejects stale or mismatched work, retaining the ticket.
    pub fn begin(&mut self, queued: Queued) -> Result<Option<Running>, WorkError<Queued>> {
        let index = match self.work_index(&queued, IrqState::Queued(queued.serial)) {
            Ok(binding) => binding,
            Err(reason) => {
                return Err(WorkError {
                    reason,
                    work: queued,
                });
            }
        };
        if self.phase == Phase::Open {
            self.pipes[index].state = IrqState::Running(queued.serial);
            Ok(Some(Running(queued)))
        } else {
            self.pipes[index].state = IrqState::Masked;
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
        let index = match self.work_index(&running.0, IrqState::Running(running.0.serial)) {
            Ok(binding) => binding,
            Err(reason) => {
                return Err(WorkError {
                    reason,
                    work: running,
                });
            }
        };
        let mut queued = running.0;
        let pipe = &mut self.pipes[index];
        let retrigger = core::mem::take(&mut pipe.retrigger);
        let disposition = if retrigger && disposition != Disposition::Fault {
            Disposition::Continue(Schedule::Immediate)
        } else {
            disposition
        };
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
        pipe.state = state;
        if let Some(line) = pipe.line {
            self.reconcile(line, io);
        }
        Ok(next)
    }

    /// Permanently close this boot's gate and mask only armed IRQs.
    ///
    /// Queued and running work retain their already-masked state.
    /// The returned exact IRQ inventory is used for external synchronization.
    pub fn close(&mut self, io: &mut impl Io) -> Closed {
        self.phase = Phase::Closed;
        for pipe in &mut self.pipes {
            pipe.retrigger = false;
            if pipe.state == IrqState::Armed {
                pipe.state = IrqState::Masked;
            }
        }
        self.reconcile_all(io);
        Closed {
            boot: self.boot,
            lines: self.lines,
        }
    }

    /// Retire a queued ticket only after the actual work cancellation
    /// guarantees it cannot begin. Running work must complete instead.
    ///
    /// # Errors
    /// Requires closed admission and the exact still-queued operation.
    pub fn cancel(&mut self, queued: Queued) -> Result<(), WorkError<Queued>> {
        let index = match self.work_index(&queued, IrqState::Queued(queued.serial)) {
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
        self.pipes[index].state = IrqState::Masked;
        Ok(())
    }

    /// Whether this boot permanently refuses interrupt and work admission.
    #[must_use = "confirm closure before joining hardware callbacks"]
    pub const fn is_closed(&self) -> bool {
        matches!(self.phase, Phase::Closed)
    }

    /// True only when the old IRQ gate is closed and all tracked work has
    /// returned. The adapter must independently synchronize IRQ delivery,
    /// join timers and other callbacks, and establish DMA quiescence.
    #[must_use = "verify the software CE work is retired before freeing resources"]
    pub fn drained(&self) -> bool {
        self.phase == Phase::Closed && self.pipes.iter().all(|pipe| pipe.state == IrqState::Masked)
    }
}
