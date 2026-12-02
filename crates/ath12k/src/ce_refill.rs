// SPDX-License-Identifier: GPL-2.0-only
//! Coalesced receive-buffer replenishment retry for one CE boot epoch.
//!
//! The reference retries failed allocation after 50 jiffies. One delayed
//! work item covers every receive pipe; updates during a running pass are
//! retained for the next pass. Closing admission never schedules new work.

use crate::{ce_owner::Identity, ce_profile::HOST, transport::BootIdentity};

/// Delayed refill retry interval in kernel jiffies.
pub const RETRY_JIFFIES: u32 = 50;

/// Failure to update or retire the coalesced refill state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Operation belongs to a different firmware boot.
    WrongBoot,
    /// Pipe is absent or has no receive destination ring.
    Pipe,
    /// Callback ownership or admission state does not permit the operation.
    State,
    /// Retry ticket serial cannot advance without wrapping.
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Idle,
    Queued(u64),
    Running(u64),
}

/// Unique queued delayed-work ticket for this CE boot.
#[derive(Debug)]
#[must_use = "schedule the delayed refill callback or return its ticket after shutdown"]
pub struct Ticket {
    boot: BootIdentity,
    serial: u64,
}

/// Unique running refill pass and its initial pending pipe set.
#[derive(Debug)]
#[must_use = "finish the pass after updating its pipe debts"]
pub struct Pass {
    ticket: Ticket,
    pipes: u16,
}

impl Pass {
    /// The receive pipes that had debt at the start of the pass.
    pub fn pipes(&self) -> impl Iterator<Item = u8> + '_ {
        let mut bits = self.pipes;
        core::iter::from_fn(move || {
            if bits == 0 {
                return None;
            }
            let pipe = u8::try_from(bits.trailing_zeros()).ok()?;
            bits &= bits - 1;
            Some(pipe)
        })
    }
}

/// Rejected transition retaining the original work owner.
#[derive(Debug)]
pub struct Rejected<T> {
    /// Reason the transition failed.
    pub reason: Error,
    /// Original ticket or running pass returned intact.
    pub owner: T,
}

/// Coalesced refill retry state for all receive pipes of one boot.
#[derive(Debug)]
pub struct Retry {
    boot: BootIdentity,
    state: State,
    debt: u16,
    serial: u64,
    closed: bool,
}

impl Retry {
    /// Construct idle retry state with no outstanding receive buffers.
    #[must_use = "retain a single retry owner for all CE receive pipes"]
    pub const fn new(boot: BootIdentity) -> Self {
        Self {
            boot,
            state: State::Idle,
            debt: 0,
            serial: 0,
            closed: false,
        }
    }

    fn schedule(&mut self) -> Result<Option<Ticket>, Error> {
        if self.closed || self.debt == 0 || self.state != State::Idle {
            return Ok(None);
        }
        let serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        self.serial = serial;
        self.state = State::Queued(serial);
        Ok(Some(Ticket {
            boot: self.boot,
            serial,
        }))
    }

    /// Update actual refill debt under the same serialization as the ring.
    ///
    /// # Errors
    /// Rejects stale boot, nonreceive pipe and exhausted ticket serial.
    pub fn update(&mut self, identity: Identity, needed: u32) -> Result<Option<Ticket>, Error> {
        if identity.boot != self.boot {
            return Err(Error::WrongBoot);
        }
        let profile = HOST.get(usize::from(identity.pipe)).ok_or(Error::Pipe)?;
        if profile.destination_entries == 0 {
            return Err(Error::Pipe);
        }
        if self.closed {
            return Err(Error::State);
        }
        let bit = 1 << identity.pipe;
        if needed == 0 {
            self.debt &= !bit;
        } else {
            self.debt |= bit;
        }
        self.schedule()
    }

    /// Begin the scheduled retry. A closed or already satisfied timer
    /// returns no work and never accesses DMA resources.
    ///
    /// # Errors
    /// Returns the original ticket on stale or mismatched callbacks.
    pub fn begin(&mut self, ticket: Ticket) -> Result<Option<Pass>, Rejected<Ticket>> {
        let reason = if ticket.boot != self.boot {
            Some(Error::WrongBoot)
        } else if self.state != State::Queued(ticket.serial) {
            Some(Error::State)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(Rejected {
                reason,
                owner: ticket,
            });
        }
        if self.closed || self.debt == 0 {
            self.state = State::Idle;
            return Ok(None);
        }
        self.state = State::Running(ticket.serial);
        Ok(Some(Pass {
            ticket,
            pipes: self.debt,
        }))
    }

    /// Finish after reporting actual remaining debt through update.
    ///
    /// # Errors
    /// Returns the pass on mismatch; serial exhaustion retains the pass
    /// so the adapter can close admission and retire it during recovery.
    pub fn finish(&mut self, pass: Pass) -> Result<Option<Ticket>, Rejected<Pass>> {
        let reason = if pass.ticket.boot != self.boot {
            Some(Error::WrongBoot)
        } else if self.state != State::Running(pass.ticket.serial) {
            Some(Error::State)
        } else if !self.closed && self.debt != 0 && self.serial == u64::MAX {
            Some(Error::Exhausted)
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(Rejected {
                reason,
                owner: pass,
            });
        }
        self.state = State::Idle;
        // The only possible error was preflighted before consuming pass.
        self.schedule().map_err(|reason| Rejected {
            reason,
            owner: pass,
        })
    }

    /// Permanently close admission before synchronizing the actual timer.
    pub const fn close(&mut self) {
        self.closed = true;
        self.debt = 0;
    }

    /// Cancel only after the platform guarantees the queued callback cannot run.
    ///
    /// # Errors
    /// Requires a closed retry owner and its exact queued ticket.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<(), Rejected<Ticket>> {
        if !self.closed {
            return Err(Rejected {
                reason: Error::State,
                owner: ticket,
            });
        }
        self.begin(ticket).map(|_| ())
    }

    /// Whether this boot permanently refuses new refill work.
    #[must_use = "do not admit another refill attempt after closure"]
    pub const fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether admission is closed and no callback remains owned.
    #[must_use = "join actual work before freeing ring or timer resources"]
    pub const fn drained(&self) -> bool {
        self.closed && matches!(self.state, State::Idle)
    }
}
