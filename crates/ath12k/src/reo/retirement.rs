// SPDX-License-Identifier: GPL-2.0-only
//! Entire-cache retirement on the original REO command/status namespace.
//!
//! No new queue command or ordinary completion can enter once the joined
//! recovery owner takes the lane. Earlier status owners remain retained
//! until complete physical quiescence, even if their terminal status has
//! been observed. The final cache command never fabricates a queue ticket.

use core::num::NonZeroU16;

mod pair;
pub use pair::{CacheProbe, MemberResult, ProbeFailure, ProbeProgress};

use super::{CommandHeader, CommandRing, DescriptorError, Error, Outcome, PendingStorage, Status};
use crate::{
    dp_hw::observation::ReoCacheBlock,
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
    #[must_use = "retain the original boot identity"]
    pub const fn boot(self) -> BootIdentity {
        self.boot
    }

    /// Original published command identity.
    #[must_use = "retain the exact published slot and deadline"]
    pub const fn attempt(self) -> CacheAttempt {
        self.attempt
    }

    /// Exact correlated hardware status.
    #[must_use = "retain the correlated original hardware result"]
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

/// Correlated whole-cache unblock followed by the original physical
/// block-information readback. This is not a DMA fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CacheRestore {
    flush: CacheFlush,
    attempt: CacheAttempt,
    status: Status,
    original: ReoCacheBlock,
}

impl CacheRestore {
    /// Original successful whole-cache flush command.
    #[must_use = "retain the successful original flush"]
    pub const fn flush(self) -> CacheFlush {
        self.flush
    }

    /// Original published whole-cache unblock command.
    #[must_use = "retain the exact unblock slot and deadline"]
    pub const fn attempt(self) -> CacheAttempt {
        self.attempt
    }

    /// Matching successful unblock status (including subtype).
    #[must_use = "retain the successful unblock status"]
    pub const fn status(self) -> Status {
        self.status
    }

    /// Original block-information word, reobserved after unblock.
    #[must_use = "reobserve the original physical cache block word"]
    pub const fn original(self) -> ReoCacheBlock {
        self.original
    }
}

/// Progress of the joined whole-cache restoration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RestoreProgress {
    /// Awaiting block readback, publication, status or restored readback.
    Waiting,
    /// Exact successful unblock and original physical word restored.
    Complete(CacheRestore),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CacheOperation {
    Flush,
    Unblock,
}

impl CacheOperation {
    const fn wire(self, address: u64) -> reo_wire::Command {
        match self {
            Self::Flush => reo_wire::Command::FlushEntireCache { address },
            Self::Unblock => reo_wire::Command::UnblockEntireCache,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Phase {
    #[default]
    Live,
    Preparing {
        deadline: u64,
    },
    Prepared,
    Closing {
        deadline: u64,
        command: CacheOperation,
    },
    Published {
        command: CacheOperation,
    },
    Flushed,
    AwaitBlock {
        deadline: u64,
    },
    AwaitRestored,
    Restored,
    Faulted(Error),
}

/// One original joined lane. Keep both receipts if restoration fails;
/// never manufacture a second cache operation or reopen ordinary commands.
#[derive(Debug, Default)]
pub(super) struct State {
    phase: Phase,
    original: Option<ReoCacheBlock>,
    address: u64,
    attempt: Option<CacheAttempt>,
    status: Option<Status>,
    flush: Option<CacheFlush>,
}

impl State {
    pub(super) const fn live(&self) -> bool {
        matches!(self.phase, Phase::Live)
    }
}

impl<B: SourceIo, T, S: PendingStorage<T>> CommandRing<B, T, S> {
    /// Join the original command namespace before taking a physical
    /// baseline. All old status owners remain retained, but their actual
    /// statuses and source consumption must be observed before either
    /// member publishes the whole-cache operation.
    ///
    /// # Errors
    /// Invalid staged source or a previously failed retirement.
    pub const fn begin_cache_prepare(&mut self, deadline: u64) -> Result<(), Error> {
        if !self.recovery.live() {
            return Err(Error::WrongState);
        }
        match self.retirement.phase {
            Phase::Live => {
                if self.source.staged() != 0 || self.source.geometry().stride_words() != 12 {
                    return self.fault_cache_retirement(Error::WrongState);
                }
                self.retirement.phase = Phase::Preparing { deadline };
                Ok(())
            }
            Phase::Preparing { .. } | Phase::Prepared => Ok(()),
            Phase::Faulted(error) => Err(error),
            _ => Err(Error::WrongState),
        }
    }

    /// Check that all original descriptors have been consumed and all
    /// outstanding statuses correlated, without retiring their owners.
    ///
    /// # Errors
    /// Invalid phase, deadline or source cursor.
    pub fn cache_prepare_progress(&mut self, now: u64) -> Result<bool, Error> {
        self.check_cache_deadline(now)?;
        if !matches!(
            self.retirement.phase,
            Phase::Preparing { .. } | Phase::Prepared
        ) {
            return Err(Error::WrongState);
        }
        self.refresh()?;
        let ready = self.source.outstanding() == 0
            && self
                .pending
                .as_ref()
                .iter()
                .flatten()
                .all(|entry| entry.retirement_observed);
        if ready {
            self.retirement.phase = Phase::Prepared;
        }
        Ok(ready)
    }

    /// Permanently close normal REO admission after all producers join.
    /// The original clear whole-cache state is captured before publishing;
    /// reentry never substitutes a new baseline or extends the deadline.
    ///
    /// # Errors
    /// Invalid original state, staged source, or a terminal lane failure.
    pub fn begin_cache_retirement(
        &mut self,
        original: ReoCacheBlock,
        address: u64,
        deadline: u64,
    ) -> Result<(), Error> {
        if !self.recovery.live() {
            return Err(Error::WrongState);
        }
        if original.boot() != self.boot {
            return Err(Error::WrongBoot);
        }
        if address == 0
            || address >= (1 << 40)
            || !address.is_multiple_of(u64::from(super::CACHE_LINE_BYTES))
        {
            return Err(Error::InvalidAllocation);
        }
        match self.retirement.phase {
            Phase::Prepared => {
                if original.entire_blocked() != Some(false) {
                    return self.fault_cache_retirement(Error::CacheBlockChanged);
                }
                self.retirement.original = Some(original);
                self.retirement.address = address;
                self.retirement.phase = Phase::Closing {
                    deadline,
                    command: CacheOperation::Flush,
                };
                Ok(())
            }
            Phase::Faulted(error) => Err(error),
            Phase::Closing {
                command: CacheOperation::Flush,
                ..
            }
            | Phase::Published {
                command: CacheOperation::Flush,
            }
            | Phase::Flushed
                if self.retirement.original == Some(original)
                    && self.retirement.address == address =>
            {
                Ok(())
            }
            _ => Err(Error::WrongState),
        }
    }

    /// Permanently fault the original joined lane, retaining all original
    /// allocations, attempts and correlated statuses.
    ///
    /// # Errors
    /// Returns the supplied error or the original terminal fault.
    pub const fn fault_cache_retirement(&mut self, error: Error) -> Result<(), Error> {
        Err(self.fail_cache(error))
    }

    const fn check_cache_deadline(&mut self, now: u64) -> Result<(), Error> {
        let deadline = match self.retirement.phase {
            Phase::Live => return Err(Error::WrongState),
            Phase::Faulted(error) => return Err(error),
            Phase::Preparing { deadline }
            | Phase::Closing { deadline, .. }
            | Phase::AwaitBlock { deadline } => deadline,
            Phase::Published { .. } | Phase::AwaitRestored => match self.retirement.attempt {
                Some(attempt) => attempt.deadline_ns,
                None => return Err(Error::WrongState),
            },
            Phase::Prepared | Phase::Flushed | Phase::Restored => return Ok(()),
        };
        if now >= deadline {
            return self.fault_cache_retirement(Error::RetirementTimeout);
        }
        Ok(())
    }

    /// Most recent command attempt, retained even on failure.
    #[must_use = "retain the original command attempt on failure"]
    pub const fn cache_attempt(&self) -> Option<CacheAttempt> {
        self.retirement.attempt
    }

    /// Most recent correlated terminal status, including hardware failure.
    #[must_use = "retain the exact correlated terminal status"]
    pub const fn cache_status(&self) -> Option<Status> {
        self.retirement.status
    }

    /// Original successful flush status retained across unblock or failure.
    #[must_use = "retain the original flush across restoration"]
    pub const fn cache_flush_receipt(&self) -> Option<CacheFlush> {
        self.retirement.flush
    }

    /// Inspect the joined flush phase without publishing.
    ///
    /// # Errors
    /// Invalid phase, deadline or terminal lane failure.
    pub fn cache_retirement_progress(&mut self, now: u64) -> Result<CacheProgress, Error> {
        self.check_cache_deadline(now)?;
        match self.retirement.phase {
            Phase::Closing {
                command: CacheOperation::Flush,
                ..
            }
            | Phase::Published {
                command: CacheOperation::Flush,
            } => Ok(CacheProgress::Waiting),
            Phase::Flushed => Ok(CacheProgress::Complete(
                self.retirement.flush.ok_or(Error::WrongState)?,
            )),
            _ => Err(Error::WrongState),
        }
    }

    /// Advance the original flush exactly once, after the paired prepare
    /// barrier and physical baseline. Retain all old pending owners even
    /// after their consumed slot is reused.
    ///
    /// # Errors
    /// Original deadline, corrupt ring, changed original block state or
    /// failed private descriptor write.
    pub fn advance_cache_retirement<E>(
        &mut self,
        now: u64,
        observed: ReoCacheBlock,
        write: impl FnOnce(&mut B, Slot, &[u8; reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<CacheProgress, CacheAdvanceError<E>> {
        let progress = self
            .cache_retirement_progress(now)
            .map_err(CacheAdvanceError::State)?;
        if let Phase::Closing { deadline, command } = self.retirement.phase {
            let original = self
                .retirement
                .original
                .ok_or(CacheAdvanceError::State(Error::WrongState))?;
            if !observed.restored_to(original) {
                return Err(CacheAdvanceError::State(
                    self.fail_cache(Error::CacheBlockChanged),
                ));
            }
            self.publish_cache_command(now, deadline, command, write)?;
        }
        Ok(progress)
    }

    const fn fail_cache(&mut self, error: Error) -> Error {
        if let Phase::Faulted(original) = self.retirement.phase {
            return original;
        }
        self.retirement.phase = Phase::Faulted(error);
        error
    }

    // A correlated status and the physical block word do not retire
    // the original source-ring cursor. Refresh the actual remote consumer
    // and reclaim only consumed slots; retain all pending status owners.
    fn cache_source_drained(&mut self) -> Result<bool, Error> {
        if let Err(error) = self.refresh() {
            return Err(self.fail_cache(error));
        }
        Ok(self.source.outstanding() == 0 && self.source.staged() == 0)
    }

    /// Advance an explicit whole-cache unblock after the correlated flush
    /// and a fresh held-bit readback. A different address-resource bitmap
    /// never authorizes publication. Successful status alone is not enough:
    /// wait for the original unblocked word and consumed source command,
    /// within the original deadline. A completed receipt remains valid
    /// only while the same original lane can be reobserved drained.
    ///
    /// # Errors
    /// Invalid phase, expired deadline, changed original block state, or
    /// failed command publication. No failed lane is reopened.
    pub fn advance_cache_unblock<E>(
        &mut self,
        now: u64,
        deadline: u64,
        observed: ReoCacheBlock,
        write: impl FnOnce(&mut B, Slot, &[u8; reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<RestoreProgress, CacheAdvanceError<E>> {
        use CacheAdvanceError::State as Failure;
        let original = self.retirement.original.ok_or(Failure(Error::WrongState))?;
        if observed.boot() != self.boot {
            return Err(Failure(Error::WrongBoot));
        }
        if self.retirement.phase == Phase::Flushed {
            self.retirement.phase = Phase::AwaitBlock { deadline };
        }
        self.check_cache_deadline(now).map_err(Failure)?;
        if let Phase::AwaitBlock { deadline } = self.retirement.phase {
            if observed.restored_to(original) {
                return Ok(RestoreProgress::Waiting);
            }
            if !observed.held_since(original) {
                return Err(Failure(self.fail_cache(Error::CacheBlockChanged)));
            }
            self.retirement.attempt = None;
            self.retirement.status = None;
            self.retirement.phase = Phase::Closing {
                deadline,
                command: CacheOperation::Unblock,
            };
        }
        match self.retirement.phase {
            Phase::Closing {
                deadline,
                command: CacheOperation::Unblock,
            } => {
                if !observed.held_since(original) {
                    return Err(Failure(self.fail_cache(Error::CacheBlockChanged)));
                }
                self.publish_cache_command(now, deadline, CacheOperation::Unblock, write)?;
            }
            Phase::Published {
                command: CacheOperation::Unblock,
            } => {}
            Phase::AwaitRestored => {
                if observed.restored_to(original) {
                    if self.cache_source_drained().map_err(Failure)? {
                        self.retirement.phase = Phase::Restored;
                    }
                } else if !observed.held_since(original) {
                    return Err(Failure(self.fail_cache(Error::CacheBlockChanged)));
                }
            }
            Phase::Restored => {
                return self
                    .revalidate_cache_restored(observed)
                    .map(RestoreProgress::Complete)
                    .map_err(Failure);
            }
            _ => return Err(Failure(Error::WrongState)),
        }
        if self.retirement.phase == Phase::Restored {
            self.restoration_receipt()
                .map(RestoreProgress::Complete)
                .map_err(Failure)
        } else {
            Ok(RestoreProgress::Waiting)
        }
    }

    fn restoration_receipt(&self) -> Result<CacheRestore, Error> {
        Ok(CacheRestore {
            flush: self.retirement.flush.ok_or(Error::WrongState)?,
            attempt: self.retirement.attempt.ok_or(Error::WrongState)?,
            status: self.retirement.status.ok_or(Error::WrongState)?,
            original: self.retirement.original.ok_or(Error::WrongState)?,
        })
    }

    /// Revalidate the already completed original restoration.
    ///
    /// The caller first consumes the original joined status snapshot.
    /// This operation has no descriptor-write closure, cannot publish,
    /// and never starts or extends an unblock deadline.
    ///
    /// # Errors
    /// Unfinished or faulted lane, changed physical word, source geometry
    /// failure or a source cursor that is no longer drained.
    pub fn revalidate_cache_restored(
        &mut self,
        observed: ReoCacheBlock,
    ) -> Result<CacheRestore, Error> {
        match self.retirement.phase {
            Phase::Restored => {}
            Phase::Faulted(error) => return Err(error),
            _ => return Err(Error::WrongState),
        }
        let receipt = self.restoration_receipt()?;
        if !observed.restored_to(receipt.original()) {
            return Err(self.fail_cache(Error::CacheBlockChanged));
        }
        if !self.cache_source_drained()? {
            return Err(self.fail_cache(Error::WrongState));
        }
        Ok(receipt)
    }

    // Both operations use the original command namespace and identical
    // slot ownership checks. Only the exact recorded command may match.
    #[inline(never)]
    fn publish_cache_command<E>(
        &mut self,
        now: u64,
        deadline: u64,
        command: CacheOperation,
        write: impl FnOnce(&mut B, Slot, &[u8; reo_wire::COMMAND_BYTES]) -> Result<(), E>,
    ) -> Result<(), CacheAdvanceError<E>> {
        self.refresh().map_err(CacheAdvanceError::State)?;
        if self.source.outstanding() != 0 {
            return Ok(());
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
            return Ok(());
        }
        let number = u16::try_from(slot.index() + 1)
            .ok()
            .and_then(NonZeroU16::new)
            .ok_or(CacheAdvanceError::State(Error::InvalidTable))?;
        let encoded = command
            .wire(self.retirement.address)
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
        self.retirement.attempt = Some(CacheAttempt {
            number,
            submitted_ns: now,
            deadline_ns: deadline,
        });
        self.retirement.phase = Phase::Published { command };
        self.source.publish();
        Ok(())
    }

    /// Consume actual statuses on the original joined destination ring.
    /// Old queue owners remain retained. Both cache operations require
    /// the exact published slot and command family; wrong tags and failed
    /// results are terminal. Unblock also requires its exact wire subtype.
    ///
    /// # Errors
    /// Foreign boot, timeout, malformed correlation or failed command.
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
        if let Phase::Published { command } = self.retirement.phase
            && let Some(attempt) = self.retirement.attempt
            && status.number() == attempt.number
        {
            if status.kind() != command.wire(self.retirement.address).kind() {
                return self.fault_cache_retirement(Error::UnmatchedStatus);
            }
            self.retirement.status = Some(status);
            if status.outcome() != Outcome::Success {
                return self.fault_cache_retirement(match command {
                    CacheOperation::Flush => Error::CacheFlushFailed,
                    CacheOperation::Unblock => Error::CacheUnblockFailed,
                });
            }
            match command {
                CacheOperation::Flush => {
                    self.retirement.flush = Some(CacheFlush {
                        boot,
                        attempt,
                        status,
                    });
                    self.retirement.phase = Phase::Flushed;
                }
                CacheOperation::Unblock => {
                    self.retirement.phase = Phase::AwaitRestored;
                }
            }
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
