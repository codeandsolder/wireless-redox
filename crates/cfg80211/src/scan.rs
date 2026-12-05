// SPDX-License-Identifier: GPL-2.0-only
//! Exactly-once ownership of asynchronous Linux scan requests.
//!
//! The driver returns the original request only after its own producer has stopped;
//! a cancel request is not a completion or firmware event fence.

use core::num::NonZeroU64;

/// Host operation identity, independent of the reused Linux request pointer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    radio: NonZeroU64,
    serial: NonZeroU64,
}

/// Original accepted request and terminal notification.
#[derive(Debug)]
pub struct Completion<T> {
    /// Original kernel request owner.
    pub request: T,
    /// True for aborted, failed or canceled scans.
    pub aborted: bool,
}

/// Invalid host operation transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Another scan is retained.
    Busy,
    /// Permanent radio closure.
    Closed,
    /// Identity exhausted.
    Exhausted,
    /// Stale or foreign operation.
    Stale,
}

#[derive(Debug)]
struct Active<I, T> {
    ticket: Ticket,
    interface: I,
    request: T,
    aborted: bool,
}

/// Single host scan lane, retaining a possibly reused pointer by value.
/// The platform serializes acceptance, abort, completion and closure.
#[derive(Debug)]
pub struct Owner<I, T> {
    radio: NonZeroU64,
    serial: u64,
    closed: bool,
    active: Option<Active<I, T>>,
}

impl<I: Copy + Eq, T> Owner<I, T> {
    /// Construct a radio lane with a unique, never reused host identity.
    #[must_use = "retain the original radio scan owner"]
    pub const fn new(radio: NonZeroU64) -> Self {
        Self {
            radio,
            serial: 0,
            closed: false,
            active: None,
        }
    }

    /// Retain the request while invoking the non-reentrant submission
    /// callback. If submission fails, Linux still owns its request.
    /// # Errors
    /// Busy, closed or serial exhausted; returns the unaccepted request.
    pub fn begin(&mut self, interface: I, request: T) -> Result<Ticket, (Error, T)> {
        if self.closed {
            return Err((Error::Closed, request));
        }
        if self.active.is_some() {
            return Err((Error::Busy, request));
        }
        let Some(serial) = self.serial.checked_add(1).and_then(NonZeroU64::new) else {
            return Err((Error::Exhausted, request));
        };
        let ticket = Ticket {
            radio: self.radio,
            serial,
        };
        self.serial = serial.get();
        self.active = Some(Active {
            ticket,
            interface,
            request,
            aborted: false,
        });
        Ok(ticket)
    }

    /// Roll back a synchronous submission rejection before callback return.
    /// # Errors
    /// Wrong operation.
    pub fn reject(&mut self, ticket: Ticket) -> Result<T, Error> {
        Ok(self.take(ticket)?.request)
    }

    fn take(&mut self, ticket: Ticket) -> Result<Active<I, T>, Error> {
        if self
            .active
            .as_ref()
            .is_none_or(|active| active.ticket != ticket)
        {
            return Err(Error::Stale);
        }
        self.active.take().ok_or(Error::Stale)
    }

    /// Request cancellation only of the exact owning interface. Duplicates
    /// do not start a second stop operation.
    pub fn abort(&mut self, interface: I) -> Option<Ticket> {
        let active = self.active.as_mut()?;
        if active.interface != interface || active.aborted {
            return None;
        }
        active.aborted = true;
        Some(active.ticket)
    }

    /// Reject new scans before joining the original producer. Returns the
    /// active ticket if one needs cancellation.
    pub fn close(&mut self) -> Option<Ticket> {
        self.closed = true;
        let active = self.active.as_mut()?;
        if active.aborted {
            return None;
        }
        active.aborted = true;
        Some(active.ticket)
    }

    /// Complete after terminal native evidence, or after the producer has
    /// been joined and can no longer reference the request.
    /// # Errors
    /// Stale or foreign ticket.
    pub fn complete(&mut self, ticket: Ticket, aborted: bool) -> Result<Completion<T>, Error> {
        let active = self.take(ticket)?;
        Ok(Completion {
            request: active.request,
            aborted: aborted || active.aborted,
        })
    }

    /// Exact outstanding request identity for final joined retirement.
    #[must_use = "match the original scan before retirement"]
    pub fn active(&self) -> Option<Ticket> {
        self.active.as_ref().map(|active| active.ticket)
    }

    /// Whether this operation remains live and was not canceled.
    #[must_use = "do not start new firmware batches for a canceled scan"]
    pub fn running(&self, ticket: Ticket) -> bool {
        self.active
            .as_ref()
            .is_some_and(|active| active.ticket == ticket && !active.aborted)
    }
}
