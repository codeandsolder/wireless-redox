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

    /// Detach the Linux request before `NETDEV_DOWN` can complete and
    /// free it independently. The native producer retains its ticket
    /// in a separate owner and must still cancel and fence its hardware.
    ///
    /// The caller serializes callback entry and all host publication.
    #[must_use = "cancel the original producer and notify Linux exactly once"]
    pub fn detach_interface(&mut self, interface: I) -> Option<(Ticket, Completion<T>)> {
        let active = self
            .active
            .as_ref()
            .filter(|active| active.interface == interface)?;
        let ticket = active.ticket;
        let active = self.active.take()?;
        Some((
            ticket,
            Completion {
                request: active.request,
                aborted: true,
            },
        ))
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

    /// Borrow the retained original request, including while cancellation
    /// is pending. This does not authorize new physical work.
    #[must_use = "correlate work to its retained request"]
    pub fn request(&self, ticket: Ticket) -> Option<&T> {
        self.active
            .as_ref()
            .filter(|active| active.ticket == ticket)
            .map(|active| &active.request)
    }

    /// Whether this operation remains live and was not canceled.
    #[must_use = "do not start new firmware batches for a canceled scan"]
    pub fn running(&self, ticket: Ticket) -> bool {
        self.active
            .as_ref()
            .is_some_and(|active| active.ticket == ticket && !active.aborted)
    }
}

/// Callback-to-worker handoff for an already reserved host request.
/// Taking the payload does not release the ticket. Cancellation remains
/// sticky while the worker is outside the queue lock.
#[derive(Debug)]
pub struct Producer<T> {
    active: Option<Work<T>>,
    closed: bool,
}

#[derive(Debug)]
struct Work<T> {
    ticket: Ticket,
    input: Option<T>,
    aborted: bool,
}

impl<T> Default for Producer<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Producer<T> {
    /// Empty open producer lane.
    #[must_use = "retain the original asynchronous producer"]
    pub const fn new() -> Self {
        Self {
            active: None,
            closed: false,
        }
    }

    /// Queue the exact accepted ticket without replacing a running owner.
    /// # Errors
    /// Closed or busy lane; returns the unaccepted input.
    pub fn submit(&mut self, ticket: Ticket, input: T) -> Result<(), (Error, T)> {
        if self.closed {
            return Err((Error::Closed, input));
        }
        if self.active.is_some() {
            return Err((Error::Busy, input));
        }
        self.active = Some(Work {
            ticket,
            input: Some(input),
            aborted: false,
        });
        Ok(())
    }

    /// The original outstanding ticket, including while its payload is
    /// being processed outside the queue lock.
    #[must_use = "retain the original ticket until the producer is joined"]
    pub fn active(&self) -> Option<Ticket> {
        self.active.as_ref().map(|work| work.ticket)
    }

    /// Take the input exactly once, retaining the ticket and abort state.
    #[must_use = "process the original input at most once"]
    pub fn take(&mut self, ticket: Ticket) -> Option<T> {
        self.active
            .as_mut()
            .filter(|work| work.ticket == ticket)?
            .input
            .take()
    }

    /// Whether this ticket can still begin or advance an RF operation.
    #[must_use = "observe cancellation before issuing more work"]
    pub fn running(&self, ticket: Ticket) -> bool {
        !self.closed
            && self
                .active
                .as_ref()
                .is_some_and(|work| work.ticket == ticket && !work.aborted)
    }

    /// Cancel only the exact retained request.
    #[must_use = "wake the original producer after cancellation"]
    pub fn abort(&mut self, ticket: Ticket) -> bool {
        let Some(work) = self.active.as_mut().filter(|work| work.ticket == ticket) else {
            return false;
        };
        let changed = !work.aborted;
        work.aborted = true;
        changed
    }

    /// Retire the ticket after native work and observation publication
    /// have stopped. Return the final sticky aborted state.
    /// # Errors
    /// Stale or foreign ticket.
    pub fn finish(&mut self, ticket: Ticket, aborted: bool) -> Result<bool, Error> {
        if self.active() != Some(ticket) {
            return Err(Error::Stale);
        }
        let work = self.active.take().ok_or(Error::Stale)?;
        Ok(aborted || work.aborted || self.closed)
    }

    /// Permanently reject new work and cancel the retained ticket.
    /// The caller still joins its worker before retiring that ticket.
    pub const fn close(&mut self) {
        self.closed = true;
        if let Some(work) = &mut self.active {
            work.aborted = true;
        }
    }

    /// Whether work can be scheduled, including cancellation processing.
    #[must_use = "do not enqueue after joining the worker"]
    pub const fn open(&self) -> bool {
        !self.closed
    }
}
