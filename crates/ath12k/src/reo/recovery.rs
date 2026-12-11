// SPDX-License-Identifier: GPL-2.0-only
//! Retained REO command/status namespace during paired same-boot recovery.
//!
//! A command number is only a ring-slot number. Discarding pending tickets
//! without reconstructing the original status ring would allow an old
//! status to complete a different queue operation after slot reuse.

use core::num::NonZeroU64;

use super::{Aborted, CommandRing, Error, Outcome, PendingStorage, Queue, Sampling, Ticket};
use crate::{
    dp_hw::Role,
    dp_poll,
    htt::umac_recovery::{Setup, Stage, StagePermit},
    srng::{ResetIo, SourceIo},
    srng_hw::restore::{Error as ResetError, Progress},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Epoch {
    setup: Setup,
    peer: Setup,
    serial: NonZeroU64,
}

impl Epoch {
    const fn new(permit: &StagePermit) -> Self {
        Self {
            setup: permit.setup(),
            peer: permit.peer(),
            serial: permit.serial(),
        }
    }

    fn follows(self, previous: Self) -> bool {
        self.setup == previous.setup && self.peer == previous.peer && self.serial > previous.serial
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum State {
    Live(Option<Epoch>),
    Disabled { epoch: Epoch, ready: u64 },
    Reconciling(Epoch),
    Faulted,
}

impl State {
    pub(super) const fn live(self) -> bool {
        matches!(self, Self::Live(_))
    }
}

impl<B: SourceIo, T, S: PendingStorage<T>> CommandRing<B, T, S> {
    fn recovery_epoch(&self, permit: &StagePermit, stage: Stage) -> Result<Epoch, Error> {
        if permit.setup().boot() != self.boot {
            return Err(Error::WrongBoot);
        }
        if permit.stage() != stage || !self.retirement.live() {
            return Err(Error::WrongState);
        }
        Ok(Epoch::new(permit))
    }

    /// Disable the original command and status rings as one namespace.
    /// Both ordinary producers must already be joined. No owner is
    /// canceled, and no new descriptor can be staged or published.
    ///
    /// # Errors
    /// A foreign permit, retired lane or uncertain physical access
    /// faults this recovery; all original pending owners are retained.
    pub fn disable_for_recovery<C: ?Sized, D>(
        &mut self,
        status: &mut dp_poll::Worker<D>,
        permit: &StagePermit,
        context: &C,
    ) -> Result<u64, ResetError<B::ResetError>>
    where
        B: ResetIo<C>,
        D: dp_poll::Io + ResetIo<C, ResetError = B::ResetError>,
    {
        let result = self.disable_pair(status, permit, context);
        if result.is_err() {
            self.recovery = State::Faulted;
        }
        result
    }

    fn disable_pair<C: ?Sized, D>(
        &mut self,
        status: &mut dp_poll::Worker<D>,
        permit: &StagePermit,
        context: &C,
    ) -> Result<u64, ResetError<B::ResetError>>
    where
        B: ResetIo<C>,
        D: dp_poll::Io + ResetIo<C, ResetError = B::ResetError>,
    {
        let epoch = self
            .recovery_epoch(permit, Stage::PostResetStart)
            .map_err(|_| ResetError::Authority)?;
        if status.boot() != self.boot || status.role() != Role::ReoStatus {
            return Err(ResetError::Authority);
        }
        match self.recovery {
            State::Live(None) => {}
            State::Live(Some(previous)) if epoch.follows(previous) => {}
            State::Disabled {
                epoch: current,
                ready,
            } if current == epoch => return Ok(ready),
            State::Faulted => return Err(ResetError::Faulted),
            _ => return Err(ResetError::Authority),
        }
        self.recovery = State::Faulted;
        let command_ready = self.source.disable_for_recovery(permit, context)?;
        let status_ready = status.disable_for_recovery(permit, context)?;
        let ready = command_ready.max(status_ready);
        self.recovery = State::Disabled { epoch, ready };
        Ok(ready)
    }

    /// Restore the original status destination and command source after
    /// the owning group has disabled and settled every UMAC ring.
    /// Pending status owners remain intact until explicitly reconciled.
    ///
    /// # Errors
    /// Partial/uncertain restoration permanently closes the namespace.
    pub fn restore_for_recovery<C: ?Sized, D>(
        &mut self,
        status: &mut dp_poll::Worker<D>,
        permit: &StagePermit,
        group_ready_ns: u64,
        context: &C,
    ) -> Result<Progress, ResetError<B::ResetError>>
    where
        B: ResetIo<C>,
        D: dp_poll::Io + ResetIo<C, ResetError = B::ResetError>,
    {
        let result = self.restore_pair(status, permit, group_ready_ns, context);
        if result.is_err() {
            self.recovery = State::Faulted;
        }
        result
    }

    fn restore_pair<C: ?Sized, D>(
        &mut self,
        status: &mut dp_poll::Worker<D>,
        permit: &StagePermit,
        group_ready_ns: u64,
        context: &C,
    ) -> Result<Progress, ResetError<B::ResetError>>
    where
        B: ResetIo<C>,
        D: dp_poll::Io + ResetIo<C, ResetError = B::ResetError>,
    {
        let epoch = self
            .recovery_epoch(permit, Stage::PostResetStart)
            .map_err(|_| ResetError::Authority)?;
        if status.boot() != self.boot || status.role() != Role::ReoStatus {
            return Err(ResetError::Authority);
        }
        let ready = match self.recovery {
            State::Disabled {
                epoch: current,
                ready,
            } if current == epoch => ready.max(group_ready_ns),
            State::Reconciling(current) if current == epoch => {
                return Ok(Progress::AlreadyRestored);
            }
            State::Faulted => return Err(ResetError::Faulted),
            _ => return Err(ResetError::Authority),
        };
        // Status first: the restored source is empty and no command can
        // enter it until the original owners have reconciled.
        let progress = status.restore_for_recovery(permit, ready, context)?;
        if !progress.complete() {
            return Ok(progress);
        }
        let progress = self.source.restore_for_recovery(permit, ready, context)?;
        if !progress.complete() {
            return Ok(progress);
        }
        self.recovery = State::Reconciling(epoch);
        Ok(Progress::Restored)
    }

    /// Whether all old pending owners have been reconciled after both
    /// physical rings were restored. This permits post-reset-start ACK,
    /// not normal command admission.
    ///
    /// # Errors
    /// Wrong original stage or incomplete physical reconstruction.
    pub fn recovery_reconciled(&self, permit: &StagePermit) -> Result<bool, Error> {
        let epoch = self.recovery_epoch(permit, Stage::PostResetStart)?;
        if self.recovery != State::Reconciling(epoch) {
            return Err(Error::WrongState);
        }
        Ok(self.pending.as_ref().iter().all(Option::is_none))
    }

    /// Reopen the reconciled command namespace at the paired completion
    /// stage. The group still controls ordinary host producer admission.
    ///
    /// # Errors
    /// Any unreconciled original command or foreign stage prevents reopening.
    pub fn resume_after_recovery(&mut self, permit: &StagePermit) -> Result<(), Error> {
        let epoch = self.recovery_epoch(permit, Stage::PostResetComplete)?;
        if self.recovery == State::Live(Some(epoch)) {
            return Ok(());
        }
        if self.recovery != State::Reconciling(epoch)
            || self.pending.as_ref().iter().any(Option::is_some)
        {
            return Err(Error::WrongState);
        }
        self.recovery = State::Live(Some(epoch));
        Ok(())
    }
}

/// Exact retained original ticket from a reconstructed command/status pair.
///
/// Its private identity prevents a fabricated drain receipt from changing
/// the state of a queue while an old status can still arrive.
#[derive(Debug)]
pub struct RecoveryAbort<T> {
    epoch: Epoch,
    slot: usize,
    aborted: Aborted<T>,
}

impl<T> RecoveryAbort<T> {
    /// Original command owner and its publication metadata.
    #[must_use = "retain the original aborted command owner and publication metadata"]
    pub const fn aborted(&self) -> &Aborted<T> {
        &self.aborted
    }
}

impl<B: SourceIo, T: Copy + Eq, S: PendingStorage<T>> CommandRing<B, T, S> {
    /// Borrow-copy the next original aborted ticket for processing
    /// outside the ring lock. The ring still retains it until acknowledged.
    /// No hardware status or success is fabricated.
    ///
    /// # Errors
    /// Foreign or incomplete reset stage.
    pub fn next_recovery_abort(
        &self,
        permit: &StagePermit,
    ) -> Result<Option<RecoveryAbort<T>>, Error> {
        let epoch = self.recovery_epoch(permit, Stage::PostResetStart)?;
        if self.recovery != State::Reconciling(epoch) {
            return Err(Error::WrongState);
        }
        Ok(self
            .pending
            .as_ref()
            .iter()
            .enumerate()
            .find_map(|(slot, entry)| {
                let entry = entry.as_ref()?;
                Some(RecoveryAbort {
                    epoch,
                    slot,
                    aborted: Aborted {
                        kind: entry.kind,
                        submitted_ns: entry.submitted_ns,
                        published: entry.owner.published(),
                        owner: match &entry.owner {
                            super::StatusOwner::Prepared(owner) => *owner,
                            super::StatusOwner::Published(owner) => **owner,
                        },
                    },
                })
            }))
    }

    /// Acknowledge only the exact first retained ticket after its actual
    /// upper owner has handled the abort. On mismatch nothing is consumed.
    ///
    /// # Errors
    /// Foreign permit, prior ticket, mismatched publication or time.
    pub fn acknowledge_recovery_abort(
        &mut self,
        permit: &StagePermit,
        receipt: &RecoveryAbort<T>,
    ) -> Result<(), Error> {
        let expected = self
            .next_recovery_abort(permit)?
            .ok_or(Error::WrongTicket)?;
        let aborted = receipt.aborted();
        let original = expected.aborted();
        if expected.epoch != receipt.epoch
            || expected.slot != receipt.slot
            || original.owner != aborted.owner
            || original.kind != aborted.kind
            || original.submitted_ns != aborted.submitted_ns
            || original.published != aborted.published
        {
            return Err(Error::WrongTicket);
        }
        let slot = self
            .pending
            .as_mut()
            .get_mut(receipt.slot)
            .ok_or(Error::WrongTicket)?;
        *slot = None;
        Ok(())
    }
}

impl<T> Queue<T> {
    /// Reconcile an aborted original ticket without pretending it
    /// completed successfully. Mutating operations retain the allocation
    /// and enter their normal failed/retry state; a read-only sample
    /// gets an explicit host drain result.
    ///
    /// # Errors
    /// Foreign stage, queue incarnation or command attempt.
    pub fn abort_for_recovery(
        &mut self,
        permit: &StagePermit,
        receipt: &RecoveryAbort<Ticket>,
        now_ms: u64,
    ) -> Result<(), Error> {
        if permit.stage() != Stage::PostResetStart || receipt.epoch != Epoch::new(permit) {
            return Err(Error::WrongState);
        }
        if permit.setup().boot() != self.allocation.id.boot {
            return Err(Error::WrongBoot);
        }
        let aborted = receipt.aborted();
        let ticket = aborted.owner;
        if ticket.allocation() != self.allocation.id
            || aborted.kind != ticket.operation().kind()
            || self.pending().map(|(ticket, _)| ticket) != Some(ticket)
        {
            return Err(Error::WrongTicket);
        }
        if let Some(Sampling::Pending {
            ticket: current, ..
        }) = self.sampling
            && current == ticket
        {
            self.sampling = Some(Sampling::Complete {
                ticket,
                result: Err(Outcome::Drained),
            });
            return Ok(());
        }
        self.complete(ticket, Outcome::Drained, now_ms)
    }
}

impl<T> Queue<T> {
    /// Reconcile one actual `QoS` descriptor under the arena's retained
    /// recovery cursor. No new ordinary command or queue allocation.
    pub(crate) fn restore_tid<E>(
        &mut self,
        permit: &StagePermit,
        reset: impl FnOnce(super::Allocation, Option<u16>) -> Result<(), E>,
    ) -> Result<(), super::QueueStageError<E>> {
        use super::{QueueStageError, State};
        if permit.setup().boot() != self.allocation.id.boot {
            return Err(QueueStageError::State(Error::WrongBoot));
        }
        if permit.stage() != Stage::PostResetStart
            || self.allocation.tid == super::Tid::NON_QOS
            || !matches!(
                self.state,
                State::Live | State::ReplayFaulted | State::BlockAckFaulted
            )
            || self.pending().is_some()
        {
            return Err(QueueStageError::State(Error::WrongState));
        }
        // A preserved BA agreement is not a preserved statistics epoch.
        // Consume a new host attempt identity before the coherent write
        // can occur; do not make a faulted old configuration live.
        let attempt = self
            .attempt
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(QueueStageError::State(Error::AttemptExhausted))?;
        let expected_window = (self.state == State::Live).then(|| {
            self.agreement()
                .map_or(2, |agreement| agreement.window().get().max(2))
        });
        reset(self.allocation, expected_window).map_err(QueueStageError::Submit)?;
        self.attempt = attempt.get();
        if let Some((agreement, _)) = self.agreement {
            self.agreement = Some((agreement, attempt));
        }
        if let Some(Sampling::Complete {
            ticket,
            result: Ok(_),
        }) = self.sampling
        {
            self.sampling = Some(Sampling::Complete {
                ticket,
                result: Err(Outcome::Drained),
            });
        }
        Ok(())
    }
}
