// SPDX-License-Identifier: GPL-2.0-only
//! Retained key install, replacement and removal over the original table.
//!
//! The physical backend claims and finishes each original operation. A new
//! key is never staged until retirement of its conflicting live key joins.

use super::{Error, Identity, Install, KeyTable, Operation, Outcome, Phase, Scope, Suite};
use crate::rx_fragments::PacketNumber;

struct Proposal<K, A> {
    algorithm: A,
    initial: Option<PacketNumber>,
    material: Option<K>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Install,
    Remove,
    Replace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Step {
    Install,
    Delete,
    Pending { operation: Operation, kind: Kind },
    Complete(Completion),
}

/// Terminal outcome of the requested mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion {
    /// Definite backend outcome, including ambiguous hardware state.
    pub outcome: Outcome,
    /// Exact live key identity on successful install (including reinstall).
    /// A removal or failed request has no new identity.
    pub identity: Option<Identity>,
}

/// Work for the original key backend; a repeated read of an outstanding
/// operation does not allocate another programming serial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Claim and program this exact operation.
    Program(Operation),
    /// The original request has terminated.
    Complete(Completion),
}

/// Securely retained proposal and original operation, not a second key table.
#[must_use = "retain through definite completion or fenced recovery"]
pub struct Mutation<K, A> {
    scope: Scope,
    index: u8,
    proposal: Option<Proposal<K, A>>,
    step: Step,
}

impl<K, A> core::fmt::Debug for Mutation<K, A> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Mutation")
            .field("scope", &self.scope)
            .field("index", &self.index)
            .field("step", &self.step)
            .finish_non_exhaustive()
    }
}

impl<K, A: Suite> Mutation<K, A> {
    /// Retain the original install material until the table accepts it.
    pub const fn install(
        scope: Scope,
        index: u8,
        algorithm: A,
        initial: Option<PacketNumber>,
        material: K,
    ) -> Self {
        Self {
            scope,
            index,
            proposal: Some(Proposal {
                algorithm,
                initial,
                material: Some(material),
            }),
            step: Step::Install,
        }
    }

    /// Retain the request to remove the exact current key in this scope.
    pub const fn delete(scope: Scope, index: u8) -> Self {
        Self {
            scope,
            index,
            proposal: None,
            step: Step::Delete,
        }
    }

    /// Original table scope.
    #[must_use = "retain the original key domain"]
    pub const fn scope(&self) -> Scope {
        self.scope
    }

    fn check<const D: usize>(&self, keys: &KeyTable<K, A, D>) -> Result<(), Error> {
        if keys.scope() != self.scope {
            return Err(Error::WrongIdentity);
        }
        Ok(())
    }

    const fn pending(&mut self, operation: Operation, kind: Kind) -> Progress {
        self.step = Step::Pending { operation, kind };
        Progress::Program(operation)
    }

    fn done(&mut self, outcome: Outcome, identity: Option<Identity>) -> Progress {
        self.proposal = None;
        let completion = Completion { outcome, identity };
        self.step = Step::Complete(completion);
        Progress::Complete(completion)
    }

    /// Check the terminal result against the table already finalized by the
    /// original claimed backend. Accepted replacement removal enables the
    /// next stage; no other result can begin a new install.
    ///
    /// # Errors
    /// Foreign, stale or not-yet-finalized operation or contradictory outcome.
    pub fn complete<const D: usize>(
        &mut self,
        keys: &KeyTable<K, A, D>,
        operation: Operation,
        outcome: Outcome,
    ) -> Result<(), Error> {
        self.check(keys)?;
        let Step::Pending {
            operation: expected,
            kind,
        } = self.step
        else {
            return Err(Error::WrongPhase);
        };
        if operation != expected {
            return Err(Error::WrongIdentity);
        }
        let expected_phase = match (kind, outcome) {
            (Kind::Install, Outcome::Accepted)
            | (Kind::Remove | Kind::Replace, Outcome::Rejected) => Phase::Live,
            (Kind::Install, Outcome::Rejected) => Phase::Retryable,
            (Kind::Remove | Kind::Replace, Outcome::Accepted) => Phase::Retired,
            (_, Outcome::Unknown) => Phase::Faulted,
        };
        let record = keys.record(operation.identity())?;
        if record.epoch != operation.serial {
            return Err(Error::WrongIdentity);
        }
        if record.claimed
            || record.phase != expected_phase
            || (outcome != Outcome::Unknown && !keys.stable())
        {
            return Err(Error::WrongPhase);
        }
        if kind == Kind::Replace && outcome == Outcome::Accepted {
            self.step = Step::Install;
        } else {
            let identity = (kind == Kind::Install && outcome == Outcome::Accepted)
                .then_some(operation.identity());
            self.done(outcome, identity);
        }
        Ok(())
    }

    /// Cancel before the physical backend claims/publishes the current step.
    /// Claimed work must instead be aborted and joined by that backend.
    ///
    /// # Errors
    /// Foreign table or claimed operation; leaves the proposal retained.
    pub fn cancel_unpublished<const D: usize>(
        &mut self,
        keys: &mut KeyTable<K, A, D>,
    ) -> Result<Completion, Error> {
        self.check(keys)?;
        match self.step {
            Step::Pending { operation, kind } => {
                match kind {
                    Kind::Install => keys.finish_install(operation, Outcome::Rejected)?,
                    Kind::Remove | Kind::Replace => {
                        keys.finish_remove(operation, Outcome::Rejected)?;
                    }
                }
                self.complete(keys, operation, Outcome::Rejected)?;
            }
            Step::Install | Step::Delete => {
                self.done(Outcome::Rejected, None);
            }
            Step::Complete(_) => {}
        }
        match self.step {
            Step::Complete(result) => Ok(result),
            _ => Err(Error::WrongPhase),
        }
    }
}

impl<K: AsRef<[u8]>, A: Suite> Mutation<K, A> {
    /// Stage the next exact operation. Identical live installation preserves
    /// the original key epoch and counters. A different key at the same
    /// index first retires the old key through the original backend.
    ///
    /// # Errors
    /// Invalid material/scope, missing removal target, or unresolved table.
    pub fn next<const D: usize>(
        &mut self,
        keys: &mut KeyTable<K, A, D>,
    ) -> Result<Progress, Error> {
        self.check(keys)?;
        match self.step {
            Step::Complete(result) => Ok(Progress::Complete(result)),
            Step::Pending { operation, .. } => Ok(Progress::Program(operation)),
            Step::Delete => {
                let identity = keys.live(self.index).ok_or(Error::WrongIdentity)?;
                let operation = keys.begin_remove(identity)?;
                Ok(self.pending(operation, Kind::Remove))
            }
            Step::Install => {
                let proposal = self.proposal.as_mut().ok_or(Error::MissingMaterial)?;
                let mut retired = None;
                match keys.stage(
                    self.index,
                    proposal.algorithm,
                    proposal.initial,
                    &mut proposal.material,
                    &mut retired,
                ) {
                    Ok(Install::Existing(identity)) => {
                        Ok(self.done(Outcome::Accepted, Some(identity)))
                    }
                    Ok(Install::Program(operation)) => {
                        // A retryable identical key may still own the original
                        // material in the table; discard only the duplicate.
                        self.proposal = None;
                        Ok(self.pending(operation, Kind::Install))
                    }
                    Err(Error::RetireRequired) => {
                        let identity = keys.live(self.index).ok_or(Error::WrongIdentity)?;
                        let operation = keys.begin_remove(identity)?;
                        Ok(self.pending(operation, Kind::Replace))
                    }
                    Err(error) => Err(error),
                }
            }
        }
    }
}
