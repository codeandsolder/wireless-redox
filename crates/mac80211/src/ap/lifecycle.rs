// SPDX-License-Identifier: GPL-2.0-only
//! AP link lifecycle and CSA transactions.
//!
//! The channel authority supplies
//! already-admitted channel-context owners; firmware adapters own submission
//! and completion, not the policy. The control plane retains template owners
//! until the matching hardware consumer has been fenced.

use core::num::NonZeroU8;

use super::{BeaconOwner, Error};

/// IEEE MLD link identity (0 through 14; 15 is reserved).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkId(u8);

impl LinkId {
    /// Check the link identity.
    ///
    /// # Errors
    /// Returns an error for reserved link IDs.
    pub const fn new(id: u8) -> Result<Self, Error> {
        if id < 15 {
            Ok(Self(id))
        } else {
            Err(Error::Link)
        }
    }

    /// Numeric link ID.
    #[must_use = "the returned identifier is not otherwise used"]
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// Monotonic identity for AP-link incarnations, shared by every link of an MLD.
#[derive(Debug, Default)]
pub struct LinkGenerations(u64);

impl LinkGenerations {
    /// Allocate a new independent link incarnation.
    ///
    /// # Errors
    /// Returns an error rather than wrapping at exhaustion.
    pub const fn allocate(&mut self, link: LinkId) -> Result<LinkIdentity, Error> {
        let Some(next) = self.0.checked_add(1) else {
            return Err(Error::Exhausted);
        };
        self.0 = next;
        Ok(LinkIdentity {
            link,
            generation: next,
        })
    }
}

/// Identity of one AP link, not reusable just because its numeric ID is free.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkIdentity {
    /// IEEE link identifier.
    pub link: LinkId,
    /// Unique generation in the interface lifetime.
    pub generation: u64,
}

/// Configured AP or P2P GO role.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Infrastructure AP.
    Ap,
    /// P2P group owner.
    GroupOwner,
}

/// Ownership of a link's complete active configuration.
#[derive(Debug)]
pub struct Configuration<C, T> {
    /// Regulatory-authorized channel context.
    pub channel: C,
    /// Immutable beacon/probe template owner.
    pub template: T,
    /// DTIM period.
    pub dtim_period: NonZeroU8,
    /// Beacon generation contract.
    pub beacon_owner: BeaconOwner,
}

/// Lifecycle phases visible to control dispatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// No active configuration.
    Stopped,
    /// Starting, not yet admitted for data.
    Starting,
    /// Beaconing and admitting traffic.
    Running,
    /// CSA announcement is in progress.
    Announcing,
    /// Channel switch is ready to submit.
    SwitchReady,
    /// Switch submitted, waiting for channel-context confirmation.
    Switching,
    /// Stop submitted or reserved; admission is closed.
    Stopping,
    /// Device outcome uncertain; configuration retained for recovery.
    Faulted,
}

/// Lifecycle operation discriminator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    /// Start AP.
    Start,
    /// Switch channel and install post-CSA configuration.
    Switch,
    /// Stop and drain AP.
    Stop,
}

/// Receipt for a single operation in a link incarnation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ticket {
    link: LinkIdentity,
    serial: u64,
    operation: Operation,
}

impl Ticket {
    /// Link incarnation the operation belongs to.
    #[must_use = "the returned identity is not otherwise used"]
    pub const fn link(self) -> LinkIdentity {
        self.link
    }

    /// Operation kind.
    #[must_use = "the returned operation is not otherwise used"]
    pub const fn operation(self) -> Operation {
        self.operation
    }
}

/// Completion evidence. A failed operation may have changed hardware state,
/// therefore uncertainty is never treated as a successful rollback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Successful operation, including all required channel/template fences.
    Applied,
    /// Confirmed failure with no hardware effect.
    Rejected,
    /// Unknown effect: recover and drain before releasing any owners.
    Uncertain,
}

/// CSA request retains the target channel and after-switch beacon until
/// completion. Announcement templates are separately retained by the adapter.
#[derive(Debug)]
pub struct Switch<C, T> {
    /// Target configuration after the switch.
    pub target: Configuration<C, T>,
    /// Userspace CSA countdown. Zero and one switch without a beacon change.
    pub count: u8,
    /// Block ordinary data while announcing/switching.
    pub block_tx: bool,
}

/// Identity of one CSA announcement transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AnnouncementId {
    link: LinkIdentity,
    serial: u64,
}

#[derive(Debug)]
struct Countdown<C, T> {
    request: Switch<C, T>,
    identity: AnnouncementId,
    remaining: u8,
    last_beacon: u64,
}

/// AP lifecycle owner for one MLD link. Caller supplies serialization and
/// ensures exact correlation of firmware completion to published tickets.
#[derive(Debug)]
pub struct ApLink<C, T> {
    identity: LinkIdentity,
    role: Role,
    serial: u64,
    phase: Phase,
    active: Option<Configuration<C, T>>,
    next: Option<Countdown<C, T>>,
    pending: Option<Ticket>,
    published: bool,
}

impl<C, T> ApLink<C, T> {
    /// Construct a stopped link.
    #[must_use = "the returned owner is not otherwise used"]
    pub const fn new(identity: LinkIdentity, role: Role) -> Self {
        Self {
            identity,
            role,
            serial: 0,
            phase: Phase::Stopped,
            active: None,
            next: None,
            pending: None,
            published: false,
        }
    }

    /// Current link phase.
    #[must_use = "the returned phase is not otherwise used"]
    pub const fn phase(&self) -> Phase {
        self.phase
    }

    /// Configured role.
    #[must_use = "the returned role is not otherwise used"]
    pub const fn role(&self) -> Role {
        self.role
    }

    /// Whether ordinary data admission is currently permitted by AP policy.
    #[must_use = "the returned admission decision is not otherwise used"]
    pub fn data_allowed(&self) -> bool {
        match self.phase {
            Phase::Running => true,
            Phase::Announcing | Phase::SwitchReady | Phase::Switching => {
                self.next.as_ref().is_some_and(|csa| !csa.request.block_tx)
            }
            _ => false,
        }
    }

    /// Borrow the active configuration; this is not data-admission evidence.
    #[must_use = "the returned configuration is not otherwise used"]
    pub const fn active(&self) -> Option<&Configuration<C, T>> {
        self.active.as_ref()
    }

    fn reserve(&mut self, operation: Operation) -> Result<Ticket, Error> {
        if self.pending.is_some() {
            return Err(Error::Busy);
        }
        self.serial = self.serial.checked_add(1).ok_or(Error::Exhausted)?;
        let ticket = Ticket {
            link: self.identity,
            serial: self.serial,
            operation,
        };
        self.pending = Some(ticket);
        Ok(ticket)
    }

    /// Reserve start; preserve the configuration on rejected admission.
    ///
    /// # Errors
    /// Returns the unchanged owner on an invalid phase or identity exhaustion.
    pub fn start(
        &mut self,
        config: Configuration<C, T>,
    ) -> Result<Ticket, (Error, Configuration<C, T>)> {
        if self.phase != Phase::Stopped {
            return Err((Error::State, config));
        }
        let ticket = match self.reserve(Operation::Start) {
            Ok(ticket) => ticket,
            Err(error) => return Err((error, config)),
        };
        self.active = Some(config);
        self.phase = Phase::Starting;
        Ok(ticket)
    }

    /// Begin CSA after channel-context reservation and announcement-template
    /// preparation succeeded. Counts zero/one do not need a CSA beacon.
    ///
    /// # Errors
    /// Returns the target owner if another transition is active.
    pub fn announce(
        &mut self,
        request: Switch<C, T>,
    ) -> Result<AnnouncementId, (Error, Switch<C, T>)> {
        if self.phase != Phase::Running {
            return Err((Error::State, request));
        }
        let Some(serial) = self.serial.checked_add(1) else {
            return Err((Error::Exhausted, request));
        };
        self.serial = serial;
        let identity = AnnouncementId {
            link: self.identity,
            serial,
        };
        let remaining = request.count;
        self.phase = if remaining > 1 {
            Phase::Announcing
        } else {
            Phase::SwitchReady
        };
        self.next = Some(Countdown {
            request,
            identity,
            remaining,
            last_beacon: 0,
        });
        Ok(identity)
    }

    /// Countdown to put into the next transmitted announcement. Like the
    /// original mac80211 non-template path, decrement before transmission.
    #[must_use = "the returned count is not otherwise used"]
    pub fn announcement_count(&self) -> Option<u8> {
        if self.phase != Phase::Announcing {
            return None;
        }
        self.next
            .as_ref()
            .map(|csa| csa.remaining.saturating_sub(1))
    }

    /// Retire an actual transmitted CSA announcement. The serial is scoped
    /// to this exact announcement, by the adapter, not merely a link ID.
    ///
    /// # Errors
    /// Returns an error for repeated, out-of-order or inconsistent evidence.
    pub fn announcement_transmitted(
        &mut self,
        identity: AnnouncementId,
        serial: u64,
        count: u8,
    ) -> Result<(), Error> {
        let expected = self.announcement_count().ok_or(Error::State)?;
        let csa = self.next.as_mut().ok_or(Error::State)?;
        if identity != csa.identity || serial <= csa.last_beacon {
            return Err(Error::Stale);
        }
        if count != expected {
            return Err(Error::State);
        }
        csa.last_beacon = serial;
        csa.remaining = count;
        if count == 1 {
            self.phase = Phase::SwitchReady;
        }
        Ok(())
    }

    /// Cancel CSA before the channel-switch command is reserved. The caller
    /// must first retire the announcement template and its producer.
    ///
    /// # Errors
    /// Returns an error if no cancellable CSA exists.
    pub fn cancel_announcement(&mut self) -> Result<Switch<C, T>, Error> {
        if !matches!(self.phase, Phase::Announcing | Phase::SwitchReady) {
            return Err(Error::State);
        }
        let csa = self.next.take().ok_or(Error::State)?;
        self.phase = Phase::Running;
        Ok(csa.request)
    }

    /// Reserve the switch after the countdown is complete.
    ///
    /// # Errors
    /// Returns an error unless the switch is ready.
    pub fn switch(&mut self) -> Result<Ticket, Error> {
        if self.phase != Phase::SwitchReady {
            return Err(Error::State);
        }
        let ticket = self.reserve(Operation::Switch)?;
        self.phase = Phase::Switching;
        Ok(ticket)
    }

    /// Reserve stop, closing admission before submission. Cancel any
    /// announcement first; uncertain operations require device recovery.
    ///
    /// # Errors
    /// Returns an error if another lifecycle transition is active.
    pub fn stop(&mut self) -> Result<Ticket, Error> {
        if self.phase != Phase::Running {
            return Err(Error::State);
        }
        let ticket = self.reserve(Operation::Stop)?;
        self.phase = Phase::Stopping;
        Ok(ticket)
    }

    /// Mark transport acceptance of a reserved operation.
    ///
    /// # Errors
    /// Returns an error for a stale or already published ticket.
    pub fn publish(&mut self, ticket: Ticket) -> Result<(), Error> {
        if self.pending != Some(ticket) || self.published {
            return Err(Error::Stale);
        }
        self.published = true;
        Ok(())
    }

    /// Cancel an operation before publication. Returns an abandoned start
    /// configuration; a cancelled switch is still ready to retry.
    ///
    /// # Errors
    /// Returns an error for a stale or published ticket.
    pub fn cancel(&mut self, ticket: Ticket) -> Result<Option<Configuration<C, T>>, Error> {
        if self.pending != Some(ticket) || self.published {
            return Err(Error::Stale);
        }
        self.pending = None;
        self.phase = match ticket.operation {
            Operation::Start => Phase::Stopped,
            Operation::Switch => Phase::SwitchReady,
            Operation::Stop => Phase::Running,
        };
        Ok(if ticket.operation == Operation::Start {
            self.active.take()
        } else {
            None
        })
    }

    /// Retire the exact published lifecycle operation. On successful switch,
    /// the adapter must have confirmed the actual target channel context and
    /// retired the old template. On stop it must have drained all producers.
    /// Returns only configurations now safe for the caller to reclaim.
    ///
    /// # Errors
    /// Returns an error for stale or unpublished evidence.
    pub fn complete(
        &mut self,
        ticket: Ticket,
        outcome: Outcome,
    ) -> Result<Option<Configuration<C, T>>, Error> {
        if self.pending != Some(ticket) || !self.published {
            return Err(Error::Stale);
        }
        self.pending = None;
        self.published = false;
        match (ticket.operation, outcome) {
            (_, Outcome::Uncertain) => {
                self.phase = Phase::Faulted;
                Ok(None)
            }
            (Operation::Start, Outcome::Applied) | (Operation::Stop, Outcome::Rejected) => {
                self.phase = Phase::Running;
                Ok(None)
            }
            (Operation::Start, Outcome::Rejected) | (Operation::Stop, Outcome::Applied) => {
                self.phase = Phase::Stopped;
                Ok(self.active.take())
            }
            (Operation::Switch, Outcome::Applied) => {
                let csa = self.next.take().ok_or(Error::State)?;
                self.phase = Phase::Running;
                Ok(self.active.replace(csa.request.target))
            }
            (Operation::Switch, Outcome::Rejected) => {
                self.phase = Phase::SwitchReady;
                Ok(None)
            }
        }
    }

    /// Consume this incarnation after external proof that all hardware and
    /// asynchronous producers are quiescent, returning retained resources.
    ///
    /// The caller must not invoke this merely because a timeout elapsed.
    #[must_use = "the returned owners require retirement"]
    pub fn reclaim_quiesced(self) -> Retained<C, T> {
        Retained {
            active: self.active,
            target: self.next.map(|csa| csa.request),
        }
    }
}

/// Owners retained by a stopped or faulted link until external quiescence.
#[derive(Debug)]
pub struct Retained<C, T> {
    /// Previously active or starting configuration.
    pub active: Option<Configuration<C, T>>,
    /// Reserved CSA target, if not yet committed.
    pub target: Option<Switch<C, T>>,
}
