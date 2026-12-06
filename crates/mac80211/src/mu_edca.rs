// SPDX-License-Identifier: GPL-2.0-only
//! Per-link MU-EDCA parameter and application ownership.
//!
//! The existing AP/MLME and TX owners supply exact link lifetimes, admitted
//! beacon snapshots and actual trigger/terminal evidence. No ordinary
//! TXQ stop is implied by MU-EDCA: trigger-based service remains eligible.
//! The caller serializes with the physical contention and beacon owners.

pub mod ap;
pub mod station;
mod wire;

use crate::telemetry::{Scope, Stamp};
pub use wire::{EXTENSION_ID, IE_LEN, PAYLOAD_LEN, Parameters, Record};

/// Rejected parameter or ownership transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Malformed or unsupported parameter encoding.
    Invalid,
    /// Wrong element identifier or length.
    Wire,
    /// Insufficient output storage.
    Space,
    /// Foreign or retired link, generation or evidence.
    Stale,
    /// Nonmonotonic or incompatible clock.
    Clock,
    /// Outstanding physical operation or unqualified owner.
    Busy,
    /// Non-reused generation exhausted.
    Exhausted,
}

/// Result of a checked MU-EDCA operation.
pub type Result<T> = core::result::Result<T, Error>;

/// Exclusive physical contention/programming authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Control {
    /// Host owns actual parameter application; no competing firmware loop.
    Host,
    /// Device owns automatic timer or parameter application.
    Device,
}

/// Outcome of an exact physical application or publication transaction.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Confirmed complete application.
    Applied,
    /// Confirmed no new state was visible or applied.
    Rejected,
    /// Cannot establish whether the new state became visible.
    Unknown,
}

/// Link-scoped nonreused owner identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Identity {
    /// Original device/radio/interface/link/peer incarnation.
    pub scope: Scope,
    /// Independent parameter owner incarnation, never reused.
    pub epoch: core::num::NonZeroU64,
}

impl Identity {
    const fn valid(self) -> bool {
        self.scope.interface.is_some() && self.scope.link.is_some()
    }
}

fn elapsed(now: Stamp, earlier: Stamp) -> Result<u64> {
    now.elapsed_ns(earlier).ok_or(Error::Clock)
}

fn next(serial: u64) -> Result<u64> {
    serial.checked_add(1).ok_or(Error::Exhausted)
}
