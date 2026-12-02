// SPDX-License-Identifier: GPL-2.0-only
//! CE interrupt and bottom-half ownership.
//!
//! The platform serializes this gate with interrupt delivery and work
//! completion. An IRQ is masked exactly once before scheduling its work.
//! Closing admission prevents a queued or running worker from re-enabling
//! the interrupt during teardown. Joining work is still an external
//! operation; neither a masked IRQ nor an empty software gate fences DMA.

use core::num::NonZeroU64;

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
}

/// Actual registered IRQs are initially disabled.
///
/// Both operations are
/// synchronous state changes, using the platform's nonblocking IRQ mask
/// API. Never call a synchronizing IRQ disable while holding this gate.
pub trait Io {
    fn mask_nosync(&mut self, pipe: u8);
    fn unmask(&mut self, pipe: u8);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Pipe {
    PollOnly,
    Masked,
    Armed,
    Queued(NonZeroU64),
    Running(NonZeroU64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Initial,
    Open,
    Closed,
}

/// A unique scheduled bottom-half operation. The platform queues it while
/// holding the gate's serialization, or retains it for shutdown cancellation.
#[derive(Debug)]
#[must_use = "queue this bottom half or cancel it after closing admission"]
pub struct Queued {
    identity: Identity,
    serial: NonZeroU64,
}

impl Queued {
    #[must_use = "route the work to its original CE pipe"]
    pub const fn identity(&self) -> Identity {
        self.identity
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
    pub fn new(boot: BootIdentity) -> Self {
        Self {
            boot,
            phase: Phase::Initial,
            pipes: HOST.map(|profile| {
                if profile.flags & DISABLE_INTERRUPT == 0
                    && (profile.source_entries != 0 || profile.destination_entries != 0)
                {
                    Pipe::Masked
                } else {
                    Pipe::PollOnly
                }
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

    /// Enable exactly the registered interrupt-driven pipes once.
    ///
    /// # Errors
    /// Rejects any restart of an existing boot's gate.
    pub fn start(&mut self, io: &mut impl Io) -> Result<(), Error> {
        if self.phase != Phase::Initial {
            return Err(Error::State);
        }
        self.phase = Phase::Open;
        for (index, pipe) in self.pipes.iter_mut().enumerate() {
            if *pipe == Pipe::Masked {
                let number = u8::try_from(index).map_err(|_| Error::Pipe)?;
                *pipe = Pipe::Armed;
                io.unmask(number);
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
        if self.phase != Phase::Open || self.pipes[index] != Pipe::Armed {
            return Ok(None);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::SerialExhausted)?;
        self.serial = serial.get();
        self.pipes[index] = Pipe::Queued(serial);
        io.mask_nosync(identity.pipe);
        Ok(Some(Queued { identity, serial }))
    }

    /// Begin the queued work, or discard it without touching DMA if the
    /// gate was closed while it was waiting.
    ///
    /// # Errors
    /// Rejects stale or mismatched work.
    pub fn begin(&mut self, queued: Queued) -> Result<Option<Running>, Error> {
        let index = self.index(queued.identity)?;
        if self.pipes[index] != Pipe::Queued(queued.serial) {
            return Err(Error::StaleWork);
        }
        if self.phase == Phase::Open {
            self.pipes[index] = Pipe::Running(queued.serial);
            Ok(Some(Running(queued)))
        } else {
            self.pipes[index] = Pipe::Masked;
            Ok(None)
        }
    }

    /// Complete a running bottom half. Rearm only while admission is open.
    ///
    /// # Errors
    /// Rejects stale or mismatched work.
    pub fn complete(&mut self, running: Running, io: &mut impl Io) -> Result<(), Error> {
        let queued = running.0;
        let index = self.index(queued.identity)?;
        if self.pipes[index] != Pipe::Running(queued.serial) {
            return Err(Error::StaleWork);
        }
        if self.phase == Phase::Open {
            self.pipes[index] = Pipe::Armed;
            io.unmask(queued.identity.pipe);
        } else {
            self.pipes[index] = Pipe::Masked;
        }
        Ok(())
    }

    /// Permanently close this boot's gate and mask only armed IRQs.
    /// Queued and running work retain their own already-masked state.
    ///
    /// # Errors
    /// Rejects impossible pipe-number geometry.
    pub fn close(&mut self, io: &mut impl Io) -> Result<(), Error> {
        self.phase = Phase::Closed;
        for (index, pipe) in self.pipes.iter_mut().enumerate() {
            if *pipe == Pipe::Armed {
                let number = u8::try_from(index).map_err(|_| Error::Pipe)?;
                *pipe = Pipe::Masked;
                io.mask_nosync(number);
            }
        }
        Ok(())
    }

    /// Retire a queued ticket only after the actual work cancellation
    /// guarantees it cannot begin. Running work must complete instead.
    ///
    /// # Errors
    /// Requires closed admission and the exact still-queued operation.
    pub fn cancel(&mut self, queued: Queued) -> Result<(), WorkError<Queued>> {
        let index = match self.index(queued.identity) {
            Ok(index) => index,
            Err(reason) => {
                return Err(WorkError {
                    reason,
                    work: queued,
                });
            }
        };
        let reason = if self.phase != Phase::Closed {
            Some(Error::State)
        } else if self.pipes[index] != Pipe::Queued(queued.serial) {
            Some(Error::StaleWork)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(WorkError {
                reason,
                work: queued,
            });
        }
        self.pipes[index] = Pipe::Masked;
        Ok(())
    }

    /// True only when the old IRQ gate is closed and all tracked work has
    /// returned. The adapter must independently synchronize IRQ delivery,
    /// join timers and other callbacks, and establish DMA quiescence.
    #[must_use = "verify the software CE work is retired before freeing resources"]
    pub fn drained(&self) -> bool {
        self.phase == Phase::Closed
            && self
                .pipes
                .iter()
                .all(|pipe| matches!(pipe, Pipe::Masked | Pipe::PollOnly))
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
