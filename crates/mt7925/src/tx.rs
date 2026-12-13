// SPDX-License-Identifier: GPL-2.0-only
//! Compose a native data WFDMA ring and the firmware-owned TX token pool.
//!
//! The descriptor contains a TXD/TXP mapping, not the payload mappings.
//! The ring keeps only the host ticket; the token pool owns ALL resources
//! until both the ring consumer and firmware release have been observed.

use crate::{
    descriptor::{Buffer, TX_POINTER_BYTES, TxDescriptor},
    pci::RingKind,
    ring::{self, Ring},
    session::Epoch,
    token::{self, Completion, FirmwareProgress, Pool, ReserveError, Ticket},
    txfree::Release,
};

/// Exact Connac3 TXD plus hardware TXP extent.
pub const METADATA_BYTES: usize = 32 + TX_POINTER_BYTES;

/// A failure requiring the caller to retain or recover the queue.
#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    /// Queue already faulted or draining.
    Inactive,
    /// A suspend attempt found outstanding descriptor or token owners.
    Busy,
    /// Ring access or ownership failure.
    Ring(ring::Error<E>),
    /// Token ownership failure.
    Token(token::Error),
    /// Higher-level packet publication admission failed.
    Publication(E),
    /// Ring or token metadata disagrees with the publication inventory.
    Inconsistent,
}

/// Data staging failure, including original resources on definite failure.
#[derive(Debug, Eq, PartialEq)]
pub enum StageError<E, M, T> {
    /// The ring or token admission rejected the operation.
    Queue(Error<E>),
    /// Token allocation or resource builder failed.
    Prepare(ReserveError<M>),
    /// TXD/TXP mapping did not have the exact expected extent.
    Metadata(T),
    /// A descriptor write failed before publication; owner returned.
    Descriptor {
        /// Hardware/backend failure.
        error: ring::Error<E>,
        /// Original prepared packet and mappings.
        owner: T,
    },
}

/// One bounded WFDMA reap observation.
#[derive(Debug, Eq, PartialEq)]
pub enum Reap<T> {
    /// No more completed descriptors are visible.
    Idle,
    /// Consumed descriptor; firmware still owns the token.
    Pending,
    /// Both completion sources have arrived.
    Complete(Completion<T>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Open,
    Paused,
    Faulted,
    Draining,
}

/// Higher-level ownership that must be armed with the data-ring doorbell.
///
/// The caller serializes the whole publication against its evidence sources.
/// Validation must not mutate reservations; arm/rollback operate on exactly
/// the original owner. Any inconsistency after arming faults the queue.
pub trait Publication<T, E> {
    /// Validate one original staged owner without changing state.
    ///
    /// # Errors
    /// The owner's higher-level reservation is not ready to publish.
    fn validate(&mut self, owner: &T) -> Result<(), E>;
    /// Atomically arm the complete higher-level batch after every owner
    /// validated, before the first native token/PID changes state.
    ///
    /// The publication owner may collect exact receipts during validation.
    /// This hook must either arm the entire collected set or leave all
    /// reservations unarmed. It is not called for an empty batch.
    ///
    /// # Errors
    /// The higher-level batch was rejected without changing ownership.
    fn arm_batch(&mut self) -> Result<(), E>;
    /// Arm one validated reservation before producer publication.
    ///
    /// # Errors
    /// The previously validated owner became inconsistent.
    fn arm(&mut self, owner: &T) -> Result<(), E>;
    /// Undo publication after a definite pre-doorbell failure.
    ///
    /// # Errors
    /// The reservation could not be restored to prepared state.
    fn rollback(&mut self, owner: &T) -> Result<(), E>;
}

impl<T, E> Publication<T, E> for () {
    fn validate(&mut self, _: &T) -> Result<(), E> {
        Ok(())
    }
    fn arm_batch(&mut self) -> Result<(), E> {
        Ok(())
    }
    fn arm(&mut self, _: &T) -> Result<(), E> {
        Ok(())
    }
    fn rollback(&mut self, _: &T) -> Result<(), E> {
        Ok(())
    }
}

/// Exclusive data TX owner; serialize staging, publication and both
/// completion paths under the same queue ownership boundary.
#[derive(Debug)]
pub struct Queue<B, S, P> {
    ring: Ring<B, S>,
    tokens: Pool<P>,
    state: State,
}

impl<B: ring::Io, S: ring::Storage<Owner = Ticket>, P: token::Storage> Queue<B, S, P> {
    /// Bind an empty data ring and token inventory.
    ///
    /// # Errors
    /// Wrong ring, outstanding descriptors, or occupied tokens; returns both
    /// owners unchanged.
    pub fn new(ring: Ring<B, S>, tokens: Pool<P>) -> Result<Self, (Ring<B, S>, Pool<P>)> {
        if ring.kind() != RingKind::TxData
            || ring.queued() != 0
            || ring.available().is_err()
            || tokens.occupied() != 0
            || tokens.available() == 0
        {
            return Err((ring, tokens));
        }
        Ok(Self {
            ring,
            tokens,
            state: State::Open,
        })
    }

    /// Borrow the physical ring backend for platform initialization.
    #[must_use = "retain the original hardware ring identity"]
    pub const fn backend(&self) -> &B {
        self.ring.backend()
    }

    /// Maximum number of additional packets that can currently be staged.
    ///
    /// # Errors
    /// The queue is closed or the ring has faulted.
    pub fn available(&self) -> Result<usize, Error<B::Error>> {
        self.require_open()?;
        Ok(self
            .ring
            .available()
            .map_err(Error::Ring)?
            .min(self.tokens.available()))
    }

    /// Number of staged descriptors not yet published to hardware.
    #[must_use = "do not publish another producer's staged batch"]
    pub const fn staged(&self) -> usize {
        self.ring.queued() - self.ring.published()
    }

    /// Device generation shared by all token and ring owners.
    #[must_use = "match the queue with its device generation"]
    pub const fn epoch(&self) -> Epoch {
        self.tokens.epoch()
    }

    /// Number of resources still retained by the token pool.
    #[must_use = "observe firmware and WFDMA completion pressure"]
    pub fn occupied(&self) -> usize {
        self.tokens.occupied()
    }

    /// Verify that both descriptor and token owners have retired in the
    /// expected publication phase. A paused queue is completion-only, not
    /// an open queue; a faulted or terminal queue is neither.
    ///
    /// # Errors
    /// Wrong phase, faulted ring, or outstanding owners.
    pub fn check_idle(&self, ordinary: bool) -> Result<(), Error<B::Error>> {
        let expected = if ordinary { State::Open } else { State::Paused };
        if self.state != expected || self.ring.is_faulted() {
            return Err(Error::Inactive);
        }
        if self.ring.queued() != 0 || self.tokens.occupied() != 0 {
            return Err(Error::Busy);
        }
        Ok(())
    }

    /// Atomically close data publication after all owners retire.
    /// A busy queue remains open so the caller can finish its drain.
    ///
    /// # Errors
    /// Outstanding descriptors/tokens or a queue that is not open.
    pub fn pause_empty(&mut self) -> Result<(), Error<B::Error>> {
        self.check_idle(true)?;
        self.state = State::Paused;
        Ok(())
    }

    /// Restore data publication after the qualified HIF resume event.
    ///
    /// # Errors
    /// Queue not paused, faulted ring or unexpected outstanding resources.
    pub fn resume_empty(&mut self) -> Result<(), Error<B::Error>> {
        self.check_idle(false)?;
        self.state = State::Open;
        Ok(())
    }

    const fn require_completion(&self) -> Result<(), Error<B::Error>> {
        if matches!(self.state, State::Open | State::Paused) {
            Ok(())
        } else {
            Err(Error::Inactive)
        }
    }

    fn require_open(&self) -> Result<(), Error<B::Error>> {
        if self.state != State::Open {
            return Err(Error::Inactive);
        }
        Ok(())
    }

    const fn token_failure(&mut self, error: token::Error) -> Error<B::Error> {
        self.state = State::Faulted;
        Error::Token(error)
    }

    /// Prepare one token-dependent TXD/TXP and original resource owner,
    /// then write the WFDMA descriptor without publishing it.
    ///
    /// # Errors
    /// No space, invalid metadata extent, builder/descriptor failure or
    /// inconsistent ownership. A definite descriptor failure returns the
    /// original owner for retry or release.
    pub fn stage<M>(
        &mut self,
        build: impl FnOnce(u16) -> Result<(P::Owner, Buffer), M>,
    ) -> Result<Ticket, StageError<B::Error, M, P::Owner>> {
        self.require_open().map_err(StageError::Queue)?;
        if self
            .ring
            .available()
            .map_err(|error| StageError::Queue(Error::Ring(error)))?
            == 0
        {
            return Err(StageError::Queue(Error::Ring(ring::Error::Full)));
        }
        let (ticket, metadata) = self
            .tokens
            .reserve_with(build)
            .map_err(StageError::Prepare)?;
        if usize::from(metadata.length()) != METADATA_BYTES {
            let owner = self
                .tokens
                .cancel(ticket)
                .map_err(|error| StageError::Queue(self.token_failure(error)))?;
            return Err(StageError::Metadata(owner));
        }
        if let Err(failure) = self.ring.stage_tx(TxDescriptor::single(metadata), ticket) {
            let owner = self
                .tokens
                .cancel(failure.owner)
                .map_err(|error| StageError::Queue(self.token_failure(error)))?;
            if self.ring.is_faulted() {
                self.state = State::Faulted;
            }
            return Err(StageError::Descriptor {
                error: failure.error,
                owner,
            });
        }
        Ok(ticket)
    }

    /// Cancel the last staged descriptor and return its unpublished owner.
    ///
    /// # Errors
    /// Closed queue, ring failure or inconsistent token metadata.
    pub fn cancel_last(&mut self) -> Result<Option<P::Owner>, Error<B::Error>> {
        self.require_open()?;
        let Some(ticket) = self.ring.cancel_last_staged().map_err(Error::Ring)? else {
            return Ok(None);
        };
        self.tokens
            .cancel(ticket)
            .map(Some)
            .map_err(|error| self.token_failure(error))
    }

    /// Whether ordinary staging and publication remain permitted.
    #[must_use = "roll back only a definite pre-doorbell failure"]
    pub fn is_open(&self) -> bool {
        self.state == State::Open && !self.ring.is_faulted()
    }

    /// Publish the complete staged batch with one WFDMA producer update.
    /// Mark every token first. If the pre-doorbell barrier fails, restore
    /// prepared state and retain the staged batch for retry/cancellation.
    /// An ambiguous producer write faults the queue and retains all owners.
    ///
    /// # Errors
    /// Ring/backend failure or an inconsistent token/descriptor inventory.
    pub fn publish(
        &mut self,
        publication: &mut impl Publication<P::Owner, B::Error>,
    ) -> Result<usize, Error<B::Error>> {
        self.require_open()?;
        let count = self.ring.queued() - self.ring.published();
        if self.ring.staged_owners().count() != count {
            self.state = State::Faulted;
            return Err(Error::Inconsistent);
        }
        for ticket in self.ring.staged_owners().copied() {
            let owner = match self.tokens.prepared_owner(ticket) {
                Ok(owner) => owner,
                Err(error) => {
                    self.state = State::Faulted;
                    return Err(Error::Token(error));
                }
            };
            publication.validate(owner).map_err(Error::Publication)?;
        }
        if count != 0 {
            publication.arm_batch().map_err(Error::Publication)?;
        }
        for ticket in self.ring.staged_owners().copied() {
            let owner = match self.tokens.prepared_owner(ticket) {
                Ok(owner) => owner,
                Err(error) => {
                    self.state = State::Faulted;
                    return Err(Error::Token(error));
                }
            };
            if let Err(error) = publication.arm(owner) {
                self.state = State::Faulted;
                return Err(Error::Publication(error));
            }
            if let Err(error) = self.tokens.publish(ticket) {
                self.state = State::Faulted;
                return Err(Error::Token(error));
            }
        }
        match self.ring.publish() {
            Ok(published) if published == count => Ok(published),
            Ok(_) => {
                self.state = State::Faulted;
                Err(Error::Inconsistent)
            }
            Err(error) => {
                if self.ring.is_faulted() {
                    self.state = State::Faulted;
                } else {
                    for ticket in self.ring.staged_owners().copied() {
                        if let Err(error) = self.tokens.undo_publish(ticket) {
                            self.state = State::Faulted;
                            return Err(Error::Token(error));
                        }
                        let owner = match self.tokens.prepared_owner(ticket) {
                            Ok(owner) => owner,
                            Err(error) => {
                                self.state = State::Faulted;
                                return Err(Error::Token(error));
                            }
                        };
                        if let Err(error) = publication.rollback(owner) {
                            self.state = State::Faulted;
                            return Err(Error::Publication(error));
                        }
                    }
                }
                Err(Error::Ring(error))
            }
        }
    }

    /// Reap one WFDMA descriptor and apply its full host ticket.
    ///
    /// # Errors
    /// Queue closed, backend failed, or token metadata is inconsistent.
    pub fn reap(&mut self) -> Result<Reap<P::Owner>, Error<B::Error>> {
        self.require_completion()?;
        let ticket = match self.ring.poll_tx() {
            Ok(ticket) => ticket,
            Err(error) => {
                self.state = State::Faulted;
                return Err(Error::Ring(error));
            }
        };
        let Some(ticket) = ticket else {
            return Ok(Reap::Idle);
        };
        let completion = self
            .tokens
            .dma_done(ticket)
            .map_err(|error| self.token_failure(error))?;
        Ok(completion.map_or(Reap::Pending, Reap::Complete))
    }

    /// Apply one decoded firmware terminal indication, independently of
    /// descriptor consumption. Unknown/duplicate IDs do not free an owner.
    ///
    /// # Errors
    /// Queue closed, wrong generation, or unpublished token.
    pub fn firmware_free(
        &mut self,
        epoch: Epoch,
        release: Release,
    ) -> Result<FirmwareProgress<P::Owner>, Error<B::Error>> {
        self.firmware_free_observed(epoch, release, |_| {})
    }

    /// Apply the firmware indication and project the original accepted
    /// token owner before either completion can remove it.
    ///
    /// # Errors
    /// Same ownership errors as `firmware_free`.
    pub fn firmware_free_observed(
        &mut self,
        epoch: Epoch,
        release: Release,
        observe: impl FnOnce(&P::Owner),
    ) -> Result<FirmwareProgress<P::Owner>, Error<B::Error>> {
        self.require_completion()?;
        self.tokens
            .firmware_free_observed(epoch, release, observe)
            .map_err(Error::Token)
    }

    /// Close all ownership transitions after a real external epoch fence.
    ///
    /// # Errors
    /// Fence belongs to a different device generation.
    pub fn begin_drain_after_fence(&mut self, epoch: Epoch) -> Result<(), Error<B::Error>> {
        self.tokens
            .begin_drain_after_fence(epoch)
            .map_err(Error::Token)?;
        self.ring.begin_drain_after_fence();
        self.state = State::Draining;
        Ok(())
    }

    /// Drain all remaining descriptors and return one resource owner after
    /// fencing. Descriptor tickets themselves own no DMA mappings.
    ///
    /// # Errors
    /// Missing fence or inconsistent ring/token metadata.
    pub fn drain_next(&mut self) -> Result<Option<P::Owner>, Error<B::Error>> {
        if self.state != State::Draining {
            return Err(Error::Inactive);
        }
        while self.ring.drain_next().map_err(Error::Ring)?.is_some() {}
        self.tokens.drain_next().map_err(Error::Token)
    }

    /// Recover both metadata stores and the ring backend after fenced drain.
    ///
    /// # Errors
    /// Queue not draining or still owns resources; returns the queue.
    pub fn into_parts_after_drain(self) -> Result<(B, S, Pool<P>), Self> {
        if self.state != State::Draining || self.tokens.occupied() != 0 || self.ring.queued() != 0 {
            return Err(self);
        }
        let Self {
            ring,
            tokens,
            state,
        } = self;
        let (backend, slots) = match ring.into_parts_after_drain() {
            Ok(parts) => parts,
            Err(ring) => {
                return Err(Self {
                    ring,
                    tokens,
                    state,
                });
            }
        };
        Ok((backend, slots, tokens))
    }
}
