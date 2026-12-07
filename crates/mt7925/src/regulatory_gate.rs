// SPDX-License-Identifier: GPL-2.0-only
//! Lock-independent host RF admission revision. The Linux notifier cannot
//! take the sleepable device operation mutex or wait for firmware.
//!
//! Admission is linearized at the acquire read of the open revision. The
//! original device operation owner must join all previously admitted
//! operations and fence autonomous transmitters before replacing policy.
//! This gate is not a hardware fence.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::session::Epoch;

const SEALED: u64 = u64::MAX - 1;

/// Exact original host-policy revision. Only the matching closed revision
/// can reopen admission after its firmware transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    epoch: Epoch,
    revision: u64,
}

/// One gate per original native device epoch.
#[derive(Debug)]
pub struct Gate {
    epoch: Epoch,
    // Bit 0 indicates open; the remaining bits are a monotonically
    // increasing revision. SEALED is terminal and can never be reopened.
    state: AtomicU64,
}

impl Gate {
    /// Initially closed, with no pending host policy.
    #[must_use = "retain one gate for the original epoch"]
    pub const fn new(epoch: Epoch) -> Self {
        Self {
            epoch,
            state: AtomicU64::new(0),
        }
    }

    /// The epoch that owns all revisions.
    #[must_use = "validate the original device identity"]
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Revoke immediately and reserve a new closed revision. At exhaustion
    /// seal permanently rather than aliasing a previous policy.
    #[must_use = "only the returned revision may reopen admission"]
    pub fn revoke(&self) -> Option<Ticket> {
        let old = self
            .state
            .try_update(Ordering::AcqRel, Ordering::Acquire, |state| {
                (state < SEALED).then(|| (state & !1) + 2)
            })
            .ok()?;
        let revision = (old & !1) + 2;
        (revision != SEALED).then_some(Ticket {
            epoch: self.epoch,
            revision,
        })
    }

    /// Check whether an exact policy revision is still awaiting publication.
    #[must_use = "discard superseded snapshots"]
    pub fn pending(&self, ticket: Ticket) -> bool {
        ticket.epoch == self.epoch && self.state.load(Ordering::Acquire) == ticket.revision
    }

    /// Publish only the original acknowledged policy. A callback which
    /// raced firmware programming wins; the stale revision cannot reopen.
    #[must_use = "check whether the exact policy was still current"]
    pub fn publish(&self, ticket: Ticket) -> bool {
        ticket.epoch == self.epoch
            && self
                .state
                .compare_exchange(
                    ticket.revision,
                    ticket.revision | 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
    }

    /// Capture the exact currently open revision for an operation spanning
    /// multiple callbacks. A subsequent reopen cannot resurrect it.
    #[must_use = "retain the original admitted revision"]
    pub fn admitted(&self) -> Option<Ticket> {
        let state = self.state.load(Ordering::Acquire);
        (state & 1 != 0).then_some(Ticket {
            epoch: self.epoch,
            revision: state & !1,
        })
    }

    /// Authorize entry under the current host policy. The surrounding
    /// operation owner must retain serialization through completion.
    #[must_use = "reject new RF operations while admission is closed"]
    pub fn allowed(&self) -> bool {
        let state = self.state.load(Ordering::Acquire);
        state & 1 != 0
    }

    /// Permanently close the epoch on shutdown. No racing publication or
    /// later regulatory notification may resurrect it.
    pub fn seal(&self) {
        self.state.store(SEALED, Ordering::Release);
    }
}

impl Gate {
    /// Whether the original acknowledged revision is still admitting.
    #[must_use = "do not treat a stale worker result as current"]
    pub fn current(&self, ticket: Ticket) -> bool {
        ticket.epoch == self.epoch && self.state.load(Ordering::Acquire) == (ticket.revision | 1)
    }
}

/// One owned snapshot and its exact original revocation revision.
#[derive(Debug)]
pub struct Update<T> {
    /// Original admission revision.
    pub ticket: Ticket,
    /// Snapshot payload, including any allocation/read failure.
    pub value: T,
}

/// Latest-only deferred snapshot owner. The surrounding short-lived queue
/// lock serializes callback delivery and the worker's take/retry operations.
#[derive(Debug)]
pub struct Latest<T> {
    receiving: Option<Ticket>,
    queued: Option<Update<T>>,
}

impl<T> Default for Latest<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Latest<T> {
    /// Empty snapshot queue.
    #[must_use = "retain the original callback queue"]
    pub const fn new() -> Self {
        Self {
            receiving: None,
            queued: None,
        }
    }

    /// Revoke and reserve the next snapshot identity under the queue
    /// owner lock, before copying or allocating any channel information.
    /// Drop any superseded unprocessed snapshot.
    #[must_use = "retain the exact snapshot revision"]
    pub fn revoke(&mut self, gate: &Gate) -> Option<Ticket> {
        self.receiving = gate.revoke();
        self.queued = None;
        self.receiving
    }

    /// Deliver only the original snapshot revision. Concurrent producers
    /// may finish copying in any order; a superseded copy must never
    /// consume or populate the newer revision's receive slot.
    #[must_use = "schedule the accepted original snapshot"]
    pub fn submit(&mut self, gate: &Gate, ticket: Ticket, value: T) -> bool {
        if self.receiving != Some(ticket) || !gate.pending(ticket) {
            return false;
        }
        self.receiving = None;
        self.queued = Some(Update { ticket, value });
        true
    }

    /// Take the latest original snapshot for processing outside the lock.
    #[must_use = "process only the still-pending revision"]
    pub fn take(&mut self, gate: &Gate) -> Option<Update<T>> {
        self.queued
            .take()
            .filter(|update| gate.pending(update.ticket))
    }

    /// Retain the exact old snapshot while draining, but never overwrite a
    /// newer notification or resurrect a superseded revision.
    #[must_use = "schedule a retry only if retained"]
    pub fn retry(&mut self, gate: &Gate, update: Update<T>) -> bool {
        if self.receiving.is_some() || self.queued.is_some() || !gate.pending(update.ticket) {
            return false;
        }
        self.queued = Some(update);
        true
    }

    /// Permanently close the queue and gate. A worker holding an old value
    /// can neither retry it nor publish it after this point.
    pub fn close(&mut self, gate: &Gate) {
        gate.seal();
        self.receiving = None;
        self.queued = None;
    }
}
