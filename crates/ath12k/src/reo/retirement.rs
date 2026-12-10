// SPDX-License-Identifier: GPL-2.0-only
//! Entire-cache retirement on the original REO command/status namespace.
//!
//! No new queue command or ordinary completion can enter once the joined
//! recovery owner takes the lane. Earlier status owners remain retained
//! until complete physical quiescence, even if their terminal status has
//! been observed. The final cache command never fabricates a queue ticket.

use core::num::NonZeroU16;

use super::{
    CommandHeader, CommandRing, DescriptorError, Error, Kind, Outcome, PendingStorage, Status,
};
use crate::{
    reo_wire,
    srng::{Slot, SourceIo},
    transport::BootIdentity,
};

/// Original published final cache command identity, retained even on a
/// failed status, timeout or transport fault.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheAttempt {
    /// Actual physical command slot number.
    pub number: NonZeroU16,
    /// Host monotonic publication time in nanoseconds.
    pub submitted_ns: u64,
    /// Original absolute retirement deadline in nanoseconds.
    pub deadline_ns: u64,
}

/// A successful, correlated entire-cache command. Not a queue allocation,
/// hardware idle, cache-block, or physical quiescence witness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheFlush {
    boot: BootIdentity,
    attempt: CacheAttempt,
    status: Status,
}

impl CacheFlush {
    /// Original device boot.
    #[must_use]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Original published command identity.
    #[must_use]
    pub const fn attempt(self) -> CacheAttempt {
        self.attempt
    }

    /// Exact correlated hardware status.
    #[must_use]
    pub const fn status(self) -> Status {
        self.status
    }
}

/// Progress of the single joined retirement command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CacheProgress {
    /// Waiting for original source consumption, a slot's old status, or
    /// the published entire-cache status.
    Waiting,
    /// The original cache command completed successfully.
    Complete(CacheFlush),
}

/// Failure before or during publication of the final cache command.
#[derive(Debug)]
pub enum CacheAdvanceError<E> {
    /// Original command namespace, deadline or ring cursor failure.
    State(Error),
    /// Encoding or writing the original private descriptor failed.
    Descriptor(DescriptorError<E>),
}

#[derive(Debug)]
pub(super) enum State {
    Live,
    Closing {
        deadline: u64,
    },
    Published(CacheAttempt),
    Complete(CacheFlush),
    Faulted {
        error: Error,
        attempt: Option<CacheAttempt>,
        status: Option<Status>,
    },
}

impl<B: SourceIo, T, S: PendingStorage<T>> CommandRing<B, T, S> {
    /// Permanently close normal REO admission, after the original host
    /// command and status producers have joined. Reentry preserves the
    /// original absolute deadline and every outstanding status owner.
    ///
    /// # Errors
    /// Invalid staged source state or a previously failed retirement.
    pub const fn begin_cache_retirement(&mut self, deadline: u64) -> Result<(), Error> {
        if !self.recovery.live() {
            return Err(Error::WrongState);
        }
        match self.retirement {
            State::Live => {
                if self.source.staged() != 0 || self.source.geometry().stride_words() != 12 {
                    return self.fault_cache_retirement(Error::WrongState);
                }
                self.retirement = State::Closing { deadline };
                Ok(())
            }
            State::Faulted { error, .. } => Err(error),
            _ => Ok(()),
        }
    }

    /// Permanently fault the original joined retirement lane. The original
    /// ring and any published owners remain retained until a physical fence.
    ///
    /// # Errors
    /// Returns the supplied error, or the original terminal fault.
    pub const fn fault_cache_retirement(&mut self, error: Error) -> Result<(), Error> {
        if let State::Faulted {
            error: original, ..
        } = self.retirement
        {
            return Err(original);
        }
        self.retirement = State::Faulted {
            error,
            attempt: self.cache_attempt(),
            status: self.cache_status(),
        };
        Err(error)
    }

    const fn check_cache_deadline(&mut self, now: u64) -> Result<(), Error> {
        let deadline = match self.retirement {
            State::Live => return Err(Error::WrongState),
            State::Faulted { error, .. } => return Err(error),
            State::Closing { deadline } => deadline,
            State::Published(attempt) => attempt.deadline_ns,
            State::Complete(_) => return Ok(()),
        };
        if now >= deadline {
            return self.fault_cache_retirement(Error::RetirementTimeout);
        }
        Ok(())
    }

    /// The original published attempt, including after failure.
    #[must_use]
    pub const fn cache_attempt(&self) -> Option<CacheAttempt> {
        match self.retirement {
            State::Published(attempt) => Some(attempt),
            State::Complete(receipt) => Some(receipt.attempt),
            State::Faulted { attempt, .. } => attempt,
            State::Live | State::Closing { .. } => None,
        }
    }

    /// The original correlated terminal status, including hardware
    /// failure. A missing status after timeout is not a success.
    #[must_use]
    pub const fn cache_status(&self) -> Option<Status> {
        match self.retirement {
            State::Complete(receipt) => Some(receipt.status),
            State::Faulted { status, .. } => status,
            _ => None,
        }
    }

    /// Inspect the retained receipt or deadline without publishing.
    ///
    /// # Errors
    /// The original retirement lane is not active or has faulted.
    pub fn cache_retirement_progress(&mut self, now: u64) -> Result<CacheProgress, Error> {
        self.check_cache_deadline(now)?;
        Ok(match self.retirement {
            State::Complete(receipt) => CacheProgress::Complete(receipt),
            _ => CacheProgress::Waiting,
        })
    }

    /// Advance the original command exactly once. Wait for old descriptor
    /// consumption and, if the next slot has an original outstanding
    /// owner, its correlated terminal status. That owner is retained,
    /// including when this last command reuses the physical slot number.
    ///
    /// # Errors
    /// Original deadline, corrupt ring, or failed private descriptor write.
    /// No error permits a second publication.
    pub fn advance_cache_retirement<E>(
        &mut self,
        now: u64,
        write: impl FnOnce(&mut B, Slot, &[u8; reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<CacheProgress, CacheAdvanceError<E>> {
        self.check_cache_deadline(now)
            .map_err(CacheAdvanceError::State)?;
        let deadline = match self.retirement {
            State::Complete(receipt) => return Ok(CacheProgress::Complete(receipt)),
            State::Published(_) => return Ok(CacheProgress::Waiting),
            State::Closing { deadline } => deadline,
            _ => return Err(CacheAdvanceError::State(Error::WrongState)),
        };
        self.refresh().map_err(CacheAdvanceError::State)?;
        if self.source.outstanding() != 0 {
            return Ok(CacheProgress::Waiting);
        }
        let slot = self
            .source
            .next_slot()
            .ok_or(CacheAdvanceError::State(Error::RingFull))?;
        let index = usize::try_from(slot.index())
            .map_err(|_| CacheAdvanceError::State(Error::InvalidTable))?;
        let pending = self
            .pending
            .as_ref()
            .get(index)
            .ok_or(CacheAdvanceError::State(Error::InvalidTable))?;
        if pending
            .as_ref()
            .is_some_and(|entry| !entry.retirement_observed)
        {
            return Ok(CacheProgress::Waiting);
        }
        let number = u16::try_from(slot.index() + 1)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(CacheAdvanceError::State(Error::InvalidTable))?;
        let encoded = reo_wire::Command::FlushEntireCache
            .encode(CommandHeader {
                number,
                status_required: true,
            })
            .map_err(|error| CacheAdvanceError::Descriptor(DescriptorError::Wire(error)))?;
        if !self.source.stage(|io, slot| {
            write(io, slot, &encoded)
                .map_err(|error| CacheAdvanceError::Descriptor(DescriptorError::Write(error)))
        })? {
            return Err(CacheAdvanceError::State(Error::RingFull));
        }
        // Record the exact status owner before making the descriptor visible.
        self.retirement = State::Published(CacheAttempt {
            number,
            submitted_ns: now,
            deadline_ns: deadline,
        });
        self.source.publish();
        Ok(CacheProgress::Waiting)
    }

    /// Consume one actual status from the original joined destination ring.
    /// Old queue statuses are correlated but do not transfer their original
    /// owners. The cache flush has a distinct terminal receipt.
    ///
    /// # Errors
    /// Foreign boot, timeout, malformed correlation or failed cache flush.
    /// A duplicate or wrong-tag status permanently faults the lane.
    pub fn cache_retirement_status(
        &mut self,
        boot: BootIdentity,
        status: Status,
        now: u64,
    ) -> Result<(), Error> {
        if boot != self.boot {
            return Err(Error::WrongBoot);
        }
        self.check_cache_deadline(now)?;
        if let State::Published(attempt) = self.retirement
            && status.number() == attempt.number
        {
            if status.kind() != Kind::FlushCache {
                return self.fault_cache_retirement(Error::UnmatchedStatus);
            }
            if status.outcome() != Outcome::Success {
                self.retirement = State::Faulted {
                    error: Error::CacheFlushFailed,
                    attempt: Some(attempt),
                    status: Some(status),
                };
                return Err(Error::CacheFlushFailed);
            }
            self.retirement = State::Complete(CacheFlush {
                boot,
                attempt,
                status,
            });
            return Ok(());
        }
        let Some(entry) = self
            .pending
            .as_mut()
            .get_mut(usize::from(status.number().get() - 1))
            .and_then(Option::as_mut)
        else {
            return self.fault_cache_retirement(Error::UnmatchedStatus);
        };
        if entry.kind != status.kind() || entry.retirement_observed {
            return self.fault_cache_retirement(Error::UnmatchedStatus);
        }
        if !entry.owner.published() {
            return self.fault_cache_retirement(Error::UnpublishedStatus);
        }
        entry.retirement_observed = true;
        Ok(())
    }
}
