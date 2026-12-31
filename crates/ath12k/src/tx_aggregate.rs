// SPDX-License-Identifier: GPL-2.0-only
//! Shared TX aggregate ownership.
//!
//! Every segment owns its extension descriptor independently. The original
//! packet, shared header and streaming DMA mappings, and original AQL charge
//! belong to the aggregate. Only the last terminal segment releases them.
//! The caller serializes aggregate state; extension cleanup and final
//! packet retirement occur outside the TX cookie pool lock.

use core::mem::{ManuallyDrop, replace};
use core::num::{NonZeroU16, NonZeroU64};

use crate::{
    cookie_pool::{Pool, Storage},
    srng::{Slot, Source, SourceIo},
    tcl,
    transport::BootIdentity,
    tx_owner::{self, Retirement, Submission},
};

/// Unique host identity for an aggregate within a device boot.
/// The owning device must allocate serials without reuse in that boot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Identity {
    /// Original device boot epoch.
    pub boot: BootIdentity,
    /// Unique aggregate serial within the boot.
    pub serial: NonZeroU64,
}

/// Authority for retirement without a terminal WBM record.
#[derive(Clone, Copy, Debug)]
pub enum Abort<'a> {
    /// Complete original device-group DMA quiescence.
    Terminal(&'a crate::platform_lifecycle::Quiesced),
    /// Original paired UMAC reset operation. The backend must separately
    /// establish both members' physical producer exclusion before use;
    /// this permit by itself does not attest that DMA stopped.
    Recovery(&'a crate::htt::umac_recovery::StagePermit),
}

impl Abort<'_> {
    /// Check that this scope names the exact original packet's boot.
    #[must_use = "validate the original packet boot before retiring it"]
    pub fn contains(self, boot: BootIdentity) -> bool {
        match self {
            Self::Terminal(proof) => proof.contains(boot),
            Self::Recovery(permit) => {
                permit.stage() == crate::htt::umac_recovery::Stage::PostResetStart
                    && permit.setup().boot() == boot
            }
        }
    }
}

/// Aggregate ownership or preparation failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Segment belongs to another aggregate.
    WrongAggregate,
    /// Segment belongs to another boot.
    WrongBoot,
    /// Requested ownership transition is not permitted.
    WrongState,
    /// All segment owners have already been issued.
    AllSegmentsIssued,
    /// Batch does not match the prepared aggregate.
    InvalidBatch,
}

/// Failed ownership transition returning the input resource.
#[derive(Debug)]
pub struct OwnerError<T> {
    /// Reason the operation failed.
    pub reason: Error,
    /// Original resource owner.
    pub owner: T,
}

/// One non-cloneable segment owner, carrying its own extension mapping.
#[derive(Debug)]
pub struct Segment<T> {
    aggregate: Identity,
    index: u16,
    extension: T,
}

impl<T> Segment<T> {
    /// Original aggregate identity.
    #[must_use = "locate the original aggregate before retiring a segment"]
    pub const fn aggregate(&self) -> Identity {
        self.aggregate
    }

    /// Segment index within the aggregate.
    #[must_use = "associate the extension with its segment"]
    pub const fn index(&self) -> u16 {
        self.index
    }

    /// Private extension descriptor owner.
    #[must_use = "locate the exact aggregate and extension owner"]
    pub const fn extension(&self) -> &T {
        &self.extension
    }

    /// Mutate only this segment's private extension owner, not its identity.
    /// The adapter can finish DMA cleanup before acquiring aggregate state.
    pub const fn extension_mut(&mut self) -> &mut T {
        &mut self.extension
    }

    /// Recover the extension when an unpublished preparation is abandoned.
    #[must_use = "retire the returned extension resource"]
    pub fn into_extension(self) -> T {
        self.extension
    }
}

/// Ordinary packets and TSO segments share the same hardware cookie pools.
#[derive(Debug)]
pub enum Owner<P, E> {
    /// Ordinary nonsegmented packet owner.
    Packet(P),
    /// Segment owner sharing an aggregate.
    Segment(Segment<E>),
}

#[derive(Debug)]
enum State<T> {
    Prepared(T),
    Published {
        shared: ManuallyDrop<T>,
        remaining: u16,
        failed: bool,
        fenced: bool,
    },
    Finished,
}

/// Final aggregate completion and recovered shared owner.
#[derive(Debug)]
pub struct Completed<T> {
    /// Original shared packet, mappings and accounting owner.
    pub owner: T,
    /// Whether every segment reported acknowledgment.
    pub acknowledged: bool,
    /// Whether any segment required a device fence rather than terminal WBM.
    pub fenced: bool,
}

/// Failed aggregate batch submission.
#[derive(Debug, Eq, PartialEq)]
pub enum SubmitError<E> {
    /// Aggregate preparation or ownership failure.
    Aggregate(Error),
    /// TX pool or ring submission failure.
    Tx(tx_owner::SubmitError<E>),
}

/// Owns the shared resources of a single TX aggregate.
///
/// Published resources deliberately do not drop on abandonment while
/// hardware may still access them. The owning device must retain the
/// aggregate until every terminal or quiesced segment is retired.
#[derive(Debug)]
#[must_use = "retain the shared packet until every segment retires"]
pub struct Aggregate<T> {
    identity: Identity,
    count: NonZeroU16,
    issued: u16,
    state: State<T>,
}

impl<T> Aggregate<T> {
    /// Create a prepared aggregate with an exact segment count.
    pub const fn new(identity: Identity, count: NonZeroU16, shared: T) -> Self {
        Self {
            identity,
            count,
            issued: 0,
            state: State::Prepared(shared),
        }
    }

    /// Original aggregate identity.
    #[must_use = "route segment owners to this aggregate"]
    pub const fn identity(&self) -> Identity {
        self.identity
    }

    /// Required segment count.
    #[must_use = "prepare exactly this many extension owners"]
    pub const fn count(&self) -> u16 {
        self.count.get()
    }

    /// Remaining segment count after publication, or none before publication.
    #[must_use = "observe the number of segments still owning shared DMA"]
    pub const fn remaining(&self) -> Option<u16> {
        match self.state {
            State::Prepared(_) => None,
            State::Published { remaining, .. } => Some(remaining),
            State::Finished => Some(0),
        }
    }

    /// Complete fallible adapter preparation before transferring the packet.
    /// Published shared resources cannot be accessed through this method.
    pub const fn prepared_mut(&mut self) -> Option<&mut T> {
        match &mut self.state {
            State::Prepared(shared) => Some(shared),
            _ => None,
        }
    }

    /// Issue each segment once in its original descriptor order.
    ///
    /// # Errors
    /// Returns the extension intact if the aggregate is no longer prepared
    /// or all segment identities have already been issued.
    pub const fn segment<E>(&mut self, extension: E) -> Result<Segment<E>, OwnerError<E>> {
        let reason = if !matches!(self.state, State::Prepared(_)) {
            Some(Error::WrongState)
        } else if self.issued == self.count.get() {
            Some(Error::AllSegmentsIssued)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(OwnerError {
                reason,
                owner: extension,
            });
        }
        let index = self.issued;
        self.issued += 1;
        Ok(Segment {
            aggregate: self.identity,
            index,
            extension,
        })
    }

    fn validate_batch<P, E, S: Storage<Owner<P, E>>>(
        &self,
        pool: &Pool<Owner<P, E>, S>,
        entries: &[Submission<Owner<P, E>>],
    ) -> Result<(), Error> {
        if !matches!(self.state, State::Prepared(_)) {
            return Err(Error::WrongState);
        }
        if pool.boot_identity() != self.identity.boot {
            return Err(Error::WrongBoot);
        }
        if self.issued != self.count.get() || entries.len() != usize::from(self.count.get()) {
            return Err(Error::InvalidBatch);
        }
        for (index, entry) in entries.iter().enumerate() {
            let Some(Owner::Segment(segment)) = entry.owner() else {
                return Err(Error::InvalidBatch);
            };
            if segment.aggregate != self.identity || usize::from(segment.index) != index {
                return Err(Error::InvalidBatch);
            }
        }
        Ok(())
    }

    /// Arm the shared owner and submit all segments in one transaction.
    ///
    /// The caller holds the aggregate, ring and one cookie pool exclusively.
    /// The packet/AQL charge is already prepared; the accounting callback
    /// installs per-descriptor pending accounting and the single packet charge.
    /// Completion callbacks must acquire aggregate state only after leaving
    /// the cookie pool lock.
    ///
    /// # Errors
    /// Rejects partial, reordered or mixed aggregates. A failed TX transaction
    /// restores the prepared shared owner and returns every extension owner
    /// to its submission record, with no visible descriptor or accounting.
    pub fn submit<B: SourceIo, P, E, W, S: Storage<Owner<P, E>>>(
        &mut self,
        pool: &mut Pool<Owner<P, E>, S>,
        ring: &mut Source<B>,
        entries: &mut [Submission<Owner<P, E>>],
        write: impl FnMut(&mut B, Slot, &[u8; tcl::COMMAND_BYTES]) -> Result<(), W>,
        account: impl FnOnce(&[Submission<Owner<P, E>>]),
    ) -> Result<u32, SubmitError<W>> {
        self.validate_batch(pool, entries)
            .map_err(SubmitError::Aggregate)?;
        let state = replace(&mut self.state, State::Finished);
        let State::Prepared(shared) = state else {
            self.state = state;
            return Err(SubmitError::Aggregate(Error::WrongState));
        };
        self.state = State::Published {
            shared: ManuallyDrop::new(shared),
            remaining: self.count.get(),
            failed: false,
            fenced: false,
        };
        match pool.submit_batch(ring, entries, write, account) {
            Ok(count) => Ok(count),
            Err(error) => {
                let state = replace(&mut self.state, State::Finished);
                self.state = match state {
                    State::Published { shared, .. } => {
                        State::Prepared(ManuallyDrop::into_inner(shared))
                    }
                    other => other,
                };
                Err(SubmitError::Tx(error))
            }
        }
    }

    fn validate_segment<E>(&self, segment: &Segment<E>) -> Result<(), Error> {
        if segment.aggregate != self.identity {
            return Err(Error::WrongAggregate);
        }
        if !matches!(self.state, State::Published { remaining: 1.., .. }) {
            return Err(Error::WrongState);
        }
        Ok(())
    }

    fn retire<E>(
        &mut self,
        segment: Segment<E>,
        acknowledged: bool,
        fence: bool,
        cleanup: impl FnOnce(E),
    ) -> Option<Completed<T>> {
        // Caller already validated a published aggregate and its unique
        // segment token. Finish all extension accesses before decrementing.
        cleanup(segment.extension);
        if let State::Published {
            remaining,
            failed,
            fenced,
            ..
        } = &mut self.state
        {
            *failed |= !acknowledged;
            *fenced |= fence;
            *remaining -= 1;
            if *remaining != 0 {
                return None;
            }
        }
        let state = replace(&mut self.state, State::Finished);
        if let State::Published {
            shared,
            failed,
            fenced,
            ..
        } = state
        {
            Some(Completed {
                owner: ManuallyDrop::into_inner(shared),
                acknowledged: !failed,
                fenced,
            })
        } else {
            self.state = state;
            None
        }
    }

    /// Retire one terminal WBM segment. The extension is cleaned up before
    /// decrementing the aggregate. The final owner includes the original
    /// packet, shared mappings and AQL charge; retire these exactly once.
    ///
    /// # Errors
    /// An unrelated or unpublished aggregate returns the entire retirement.
    pub fn complete<E>(
        &mut self,
        completion: Retirement<Segment<E>>,
        cleanup: impl FnOnce(E),
    ) -> Result<Option<Completed<T>>, OwnerError<Retirement<Segment<E>>>> {
        if completion.identity.boot != self.identity.boot {
            return Err(OwnerError {
                reason: Error::WrongBoot,
                owner: completion,
            });
        }
        if let Err(reason) = self.validate_segment(&completion.owner) {
            return Err(OwnerError {
                reason,
                owner: completion,
            });
        }
        let acknowledged = completion.terminal.release().acknowledged();
        Ok(self.retire(completion.owner, acknowledged, false, cleanup))
    }

    /// Retire a segment recovered by the original cookie-pool drain.
    /// Both recovery and terminal scopes require actual physical exclusion.
    ///
    /// # Errors
    /// Returns the original segment on wrong boot or aggregate state.
    pub fn abort<E>(
        &mut self,
        scope: Abort<'_>,
        segment: Segment<E>,
        cleanup: impl FnOnce(E),
    ) -> Result<Option<Completed<T>>, OwnerError<Segment<E>>> {
        if !scope.contains(self.identity.boot) {
            return Err(OwnerError {
                reason: Error::WrongBoot,
                owner: segment,
            });
        }
        if let Err(reason) = self.validate_segment(&segment) {
            return Err(OwnerError {
                reason,
                owner: segment,
            });
        }
        Ok(self.retire(segment, false, true, cleanup))
    }

    /// Abandon a never-published aggregate and recover the shared owner.
    /// The caller separately discards its unpublished extension owners.
    ///
    /// # Errors
    /// Returns the aggregate unchanged after publication or retirement.
    pub fn cancel(mut self) -> Result<T, Self> {
        let state = replace(&mut self.state, State::Finished);
        if let State::Prepared(shared) = state {
            Ok(shared)
        } else {
            self.state = state;
            Err(self)
        }
    }
}
