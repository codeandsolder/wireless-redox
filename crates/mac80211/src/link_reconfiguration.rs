// SPDX-License-Identifier: GPL-2.0-only
//! Transactional MLD link changes.
//!
//! The existing inventory and TX/BA/key owners retain resources; this
//! authority coordinates exact lifetimes.
//! Callers serialize all changes with those owners and qualify protection,
//! capabilities, channel admission, TTLM and actual driver evidence.

mod authority;
pub mod wire;

use crate::mlme::topology::{Address, LINK_COUNT};
pub use authority::{Authority, Change, Deadline, Id, LinkState, Notice, Pending, Removal, Ticket};
use core::num::NonZeroU64;

/// All representable IEEE link numbers (15 is reserved).
pub const LINK_MASK: u16 = (1 << LINK_COUNT) - 1;

/// Error in link reconfiguration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Invalid geometry or identifiers.
    Invalid,
    /// Unqualified feature or wire operation.
    Unsupported,
    /// Malformed frame or missing/duplicate profile.
    Wire,
    /// Insufficient caller scratch or exhausted serial.
    Capacity,
    /// Wrong association, link incarnation or transaction.
    Stale,
    /// Conflicting transaction or occupied link.
    Busy,
    /// Invalid lifecycle transition.
    State,
    /// No surviving eligible link.
    NoSurvivor,
    /// Clock or time interval not qualified.
    Clock,
}

/// Result of a checked reconfiguration operation.
pub type Result<T> = core::result::Result<T, Error>;

/// Exact associated MLD incarnation; radio identities belong to each link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mld {
    /// Device/reset incarnation.
    pub device: NonZeroU64,
    /// Interface incarnation.
    pub interface: NonZeroU64,
    /// Peer association incarnation, not a reusable station index.
    pub peer: NonZeroU64,
    /// Logical local MLD address.
    pub local: Address,
    /// Logical peer MLD address.
    pub remote: Address,
}

/// Explicit frontend and peer qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Support {
    /// Negotiated dynamic link addition.
    pub add: bool,
    /// Negotiated dynamic link deletion.
    pub delete: bool,
    /// Qualified AP removal notification and timer handling.
    pub timed: bool,
}
