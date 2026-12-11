// SPDX-License-Identifier: GPL-2.0-only
//! Target Wake Time agreement ownership, independent of driver transport.
//!
//! The platform supplies negotiated parameters, exact peer incarnations,
//! command receipts and clock observations. Predictions do not establish
//! actual wakefulness, transmission authorization or packet completion.
//! Keep AP buffering, channel admission and TX status in their original owners.

mod authority;
mod window;
pub mod wire;

pub use authority::{
    Action, Applied, Authority, Availability, CommandOutcome, CommandStage, Completion, Evidence,
    HostService, Id, PacketEvent, PacketStage, Pending, Slot, State, Ticket, View, WindowId,
};
pub use window::{Position, Recurrence, Schedule, TimeRange, Window};

use crate::telemetry::Scope;

/// Invalid or stale agreement operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid identifier, time geometry or wire field.
    Invalid,
    /// Feature not qualified for this frontend and peer.
    Unsupported,
    /// Stale agreement incarnation or action ticket.
    Stale,
    /// Agreement or command already exists or is in progress.
    Busy,
    /// No available agreement slot or exhausted incarnation counter.
    Capacity,
    /// Foreign clock epoch or frequency.
    Clock,
    /// Ambiguous half-range modular time.
    Ambiguous,
    /// Nonmonotonic command time.
    OutOfOrder,
    /// Action invalid for the current agreement state.
    State,
    /// Completion does not match the outstanding action.
    Completion,
    /// Admission closed for this agreement or the authority.
    Closed,
}

/// Checked TWT operation.
pub type Result<T> = core::result::Result<T, Error>;

/// Exact individual flow or broadcast schedule identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Flow {
    /// Three-bit individual flow identifier.
    Individual(u8),
    /// Five-bit broadcast agreement identifier.
    Broadcast(u8),
}

/// Agreement scope. A broadcast agreement can be local to an interface or
/// a membership negotiated with a particular peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Key {
    scope: Scope,
    flow: Flow,
}

impl Key {
    /// Qualify a flow against exact interface, radio and peer incarnations.
    /// # Errors
    /// Missing interface/individual peer, or out-of-range flow identifier.
    pub const fn new(scope: Scope, flow: Flow) -> Result<Self> {
        if scope.interface.is_none() {
            return Err(Error::Invalid);
        }
        match flow {
            Flow::Individual(id) if id < 8 && scope.peer.is_some() => {}
            Flow::Broadcast(id) if id < 32 => {}
            _ => return Err(Error::Invalid),
        }
        Ok(Self { scope, flow })
    }

    /// Original agreement scope.
    #[must_use = "retain the original peer and radio incarnations"]
    pub const fn scope(self) -> Scope {
        self.scope
    }

    /// Original flow identifier.
    #[must_use = "retain the original flow identifier"]
    pub const fn flow(self) -> Flow {
        self.flow
    }
}

/// Qualified features of the actual adapter, local role and peer.
/// A capability bit means support was established, not merely advertised by
/// a firmware debug string or an unverified wire field.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Features(u16);

impl Features {
    /// No qualified operations.
    pub const NONE: Self = Self(0);
    /// Individual TWT negotiation.
    pub const INDIVIDUAL: Self = Self(1 << 0);
    /// Broadcast TWT negotiation or membership.
    pub const BROADCAST: Self = Self(1 << 1);
    /// Implicit periodic recurrence.
    pub const IMPLICIT: Self = Self(1 << 2);
    /// Explicit (non-automatically repeating) agreement.
    pub const EXPLICIT: Self = Self(1 << 3);
    /// Announced wake.
    pub const ANNOUNCED: Self = Self(1 << 4);
    /// Unannounced wake.
    pub const UNANNOUNCED: Self = Self(1 << 5);
    /// Trigger-based agreement.
    pub const TRIGGER: Self = Self(1 << 6);
    /// Protected service period.
    pub const PROTECTED: Self = Self(1 << 7);
    /// Host owns service-window decisions.
    pub const HOST: Self = Self(1 << 8);
    /// Firmware owns service-window decisions.
    pub const FIRMWARE: Self = Self(1 << 9);
    /// Pause an existing agreement.
    pub const PAUSE: Self = Self(1 << 10);
    /// Resume a paused agreement.
    pub const RESUME: Self = Self(1 << 11);
    /// Nudge a live agreement to an accepted new target time.
    pub const NUDGE: Self = Self(1 << 12);
    /// Qualified agreement termination path.
    pub const TERMINATE: Self = Self(1 << 13);

    /// Combine independently qualified features.
    #[must_use = "retain the combined feature qualification"]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether every requested feature is qualified.
    #[must_use = "check feature qualification before issuing an action"]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    const fn validate(self, key: Key, agreement: Agreement) -> Result<()> {
        let flow = match key.flow {
            Flow::Individual(_) => Self::INDIVIDUAL,
            Flow::Broadcast(_) => Self::BROADCAST,
        };
        let recurrence = match agreement.schedule.recurrence() {
            Recurrence::Implicit => Self::IMPLICIT,
            Recurrence::Explicit => Self::EXPLICIT,
        };
        let announced = match agreement.announcement {
            Announcement::Announced => Self::ANNOUNCED,
            Announcement::Unannounced => Self::UNANNOUNCED,
        };
        let owner = match agreement.owner {
            Owner::Host => Self::HOST,
            Owner::Firmware => Self::FIRMWARE,
        };
        let mut required = flow
            .union(recurrence)
            .union(announced)
            .union(owner)
            .union(Self::TERMINATE);
        if agreement.triggered {
            required = required.union(Self::TRIGGER);
        }
        if agreement.protected {
            required = required.union(Self::PROTECTED);
        }
        if !self.contains(required) {
            return Err(Error::Unsupported);
        }
        Ok(())
    }
}

/// Which side owns actual wake/service-window control.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Owner {
    /// Native frontend coordinates service with existing AP/TX owners.
    Host,
    /// Firmware owns service scheduling; host may use advisory predictions.
    Firmware,
}

/// Whether the requester must announce its availability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Announcement {
    /// Announced agreement.
    Announced,
    /// Unannounced agreement.
    Unannounced,
}

/// Normalized negotiated parameters. This is not a vendor command layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Agreement {
    /// Qualified TSF schedule.
    pub schedule: Schedule,
    /// Service-window control owner.
    pub owner: Owner,
    /// Announced or unannounced mode.
    pub announcement: Announcement,
    /// Trigger-based service.
    pub triggered: bool,
    /// Protected service period.
    pub protected: bool,
}
