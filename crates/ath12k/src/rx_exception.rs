// SPDX-License-Identifier: GPL-2.0-only
//! Retryable retirement of a fully acquired REO exception link chain.
//!
//! Each link is returned only after all referenced packet owners have
//! transferred. Return requests may outlive the poll that accounted the
//! packet buffers. Full SW2WBM rings do not discard outstanding claims.

use crate::{
    rx_link::{self, Chain, ChainError, ChainStorage, LinkCookie, ReturnRequest},
    rx_route::Origin,
};

/// Failure staging or retiring acquired exception-chain link returns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Previous return requests are still pending.
    Busy,
    /// No usable bounded return scratch is available.
    EmptyScratch,
    /// Caller-provided scratch already contains return owners.
    OccupiedScratch,
    /// Link return belongs to a different physical receive origin.
    WrongOrigin,
    /// Exception-chain state does not permit the requested transfer.
    Chain(ChainError),
    /// Coherent bank identity or return publication validation failed.
    Link(rx_link::Error),
}

impl From<ChainError> for Error {
    fn from(error: ChainError) -> Self {
        Self::Chain(error)
    }
}

/// A consecutive run on one coherent bank. Only that bank's owner may
/// publish these requests. A partially posted run is retryable.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Run {
    /// Original physical receive origin of this run.
    pub origin: Origin,
    /// Registered coherent bank index shared by all requests in the run.
    pub bank: u8,
    /// Consecutive indices of retained return requests in scratch.
    pub records: core::ops::Range<usize>,
}

/// Bounded return scratch, kept separate from the chain and the DMA ring.
#[derive(Debug)]
pub struct Returns<S> {
    storage: S,
    next: usize,
}

impl<S: AsRef<[Option<ReturnRequest>]> + AsMut<[Option<ReturnRequest>]>> Returns<S> {
    /// # Errors
    /// Requires vacant, nonempty storage.
    pub fn new(storage: S) -> Result<Self, Error> {
        if storage.as_ref().is_empty() {
            return Err(Error::EmptyScratch);
        }
        if storage.as_ref().iter().any(Option::is_some) {
            return Err(Error::OccupiedScratch);
        }
        Ok(Self { storage, next: 0 })
    }

    /// Whether any link return request remains owned by this scratch.
    #[must_use = "do not abandon retained return requests"]
    pub fn pending(&self) -> bool {
        self.storage.as_ref().iter().any(Option::is_some)
    }

    /// Transfer the next bounded batch from a drained chain. Do not copy
    /// or recreate any claimed link identity.
    ///
    /// # Errors
    /// Outstanding returns or an undrained chain are rejected.
    pub fn fill<C: ChainStorage>(&mut self, chain: &mut Chain<C>) -> Result<usize, Error> {
        if self.pending() {
            return Err(Error::Busy);
        }
        let mut count = 0;
        for slot in self.storage.as_mut() {
            if self.next >= chain.len() {
                break;
            }
            *slot = Some(chain.take_idle(self.next)?);
            self.next += 1;
            count += 1;
        }
        Ok(count)
    }

    /// Queue the single link returned by the fragment path. The caller
    /// keeps the input intact if scratch is occupied.
    ///
    /// # Errors
    /// Rejects an outstanding return or an absent input.
    pub fn fragment(&mut self, input: &mut Option<ReturnRequest>) -> Result<(), Error> {
        if self.pending() || self.next != 0 {
            return Err(Error::Busy);
        }
        self.storage.as_mut()[0] = Some(input.take().ok_or(Error::EmptyScratch)?);
        Ok(())
    }

    /// Find a contiguous nonempty run in original order. Stop at any
    /// different device or bank; do not make a per-entry doorbell.
    ///
    /// # Errors
    /// Invalid bank cookie is reported before publication.
    pub fn run(&self) -> Result<Option<Run>, Error> {
        let storage = self.storage.as_ref();
        let Some(start) = storage.iter().position(Option::is_some) else {
            return Ok(None);
        };
        let request = storage[start].as_ref().ok_or(Error::EmptyScratch)?;
        let origin = request.origin();
        let bank = LinkCookie::decode(request.address().cookie)
            .map_err(Error::Link)?
            .bank();
        let mut end = start + 1;
        for request in &storage[end..] {
            let Some(request) = request else { break };
            if request.origin() != origin
                || LinkCookie::decode(request.address().cookie)
                    .map_err(Error::Link)?
                    .bank()
                    != bank
            {
                break;
            }
            end += 1;
        }
        Ok(Some(Run {
            origin,
            bank,
            records: start..end,
        }))
    }

    /// Access only a run matching the currently retained requests.
    ///
    /// # Errors
    /// Rejects a stale or fabricated run.
    pub fn records(&mut self, run: &Run) -> Result<&mut [Option<ReturnRequest>], Error> {
        if self.run()?.as_ref() != Some(run) {
            return Err(Error::WrongOrigin);
        }
        Ok(&mut self.storage.as_mut()[run.records.clone()])
    }

    /// Reclaim outstanding original return requests without publishing
    /// a stale SW2WBM command. The idle-list rebuild publishes the
    /// reclaimed links under their existing bank ownership.
    ///
    /// Both original producers must be excluded and all old referenced
    /// packets reconciled. The callback returns the original bank's
    /// exact receipt before the idle-list rebuild.
    ///
    /// # Errors
    /// A failed reclaim retains the failed and later requests. Previously
    /// joined requests are not replayed.
    pub fn reconcile_for_recovery<E>(
        &mut self,
        mut reclaim: impl FnMut(&rx_link::Claim) -> Result<rx_link::Reclaimed, E>,
    ) -> Result<(), rx_link::RecoveryError<E>> {
        for slot in self.storage.as_mut() {
            if let Some(request) = slot.as_ref() {
                let receipt = reclaim(request.claim()).map_err(rx_link::RecoveryError::Claim)?;
                if !receipt.matches(request.claim()) {
                    return Err(rx_link::RecoveryError::Identity);
                }
                *slot = None;
            }
        }
        self.next = 0;
        Ok(())
    }

    /// Recycle the original traversal allocation after every link return
    /// has been published. A retained fragment uses `Chain::recycle` directly.
    ///
    /// # Errors
    /// Rejects live return requests and incomplete chain transfer.
    pub fn finish<C: ChainStorage>(
        &mut self,
        chain: &mut Option<Chain<C>>,
        storage: &mut Option<C>,
    ) -> Result<(), Error> {
        if self.pending() {
            return Err(Error::Busy);
        }
        if chain.as_ref().is_none_or(|chain| self.next != chain.len()) {
            return Err(Error::Chain(ChainError::NotReady));
        }
        Chain::recycle(chain, storage)?;
        self.next = 0;
        Ok(())
    }
}
