// SPDX-License-Identifier: GPL-2.0-only
//! Original MCU mailbox admission identity, independent of wire sequence.
//!
//! The single mailbox producer serializes both receive rings. Capture the
//! original monotonic clock sample under that serialization and retain the
//! receipt through all deferred work. A boundary is not a hardware fence.

use core::num::NonZeroU64;
use wireless_mac80211::telemetry::{Clock, Stamp};

use crate::{pci::RingKind, session::Epoch};

/// An original CPU-owned MCU receive admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Origin {
    epoch: Epoch,
    ring: RingKind,
    serial: NonZeroU64,
    stamp: Stamp,
}

impl Origin {
    /// Original device boot epoch.
    #[must_use = "correlate the original device epoch"]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }

    /// Physical receive stream, not the descriptor packet type.
    #[must_use = "correlate the physical receive ring"]
    pub const fn ring(self) -> RingKind {
        self.ring
    }

    /// Nonreused mailbox admission sequence.
    #[must_use = "retain the original receive ordering"]
    pub const fn serial(self) -> NonZeroU64 {
        self.serial
    }

    /// Original monotonic host clock observation.
    #[must_use = "retain the original receive timestamp"]
    pub const fn stamp(self) -> Stamp {
        self.stamp
    }
}

/// Snapshot of the last admitted receive serial, for an externally fenced
/// lifecycle boundary. Sample under the same queue serialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Boundary {
    epoch: Epoch,
    clock: Clock,
    serial: u64,
}

impl Boundary {
    /// Original mailbox epoch.
    #[must_use = "correlate the original device epoch"]
    pub const fn epoch(self) -> Epoch {
        self.epoch
    }

    /// Original mailbox clock.
    #[must_use = "correlate the original receive clock"]
    pub const fn clock(self) -> Clock {
        self.clock
    }

    /// Last admitted serial; zero denotes an empty new mailbox.
    #[must_use = "retain the original receive ordering"]
    pub const fn serial(self) -> u64 {
        self.serial
    }

    /// Whether an original receipt is strictly after this boundary, in the
    /// same mailbox epoch and clock. This does not qualify hardware output.
    #[must_use = "check the receive prefix boundary"]
    pub fn precedes(self, origin: Origin) -> bool {
        self.epoch == origin.epoch
            && self.clock == origin.stamp.clock
            && self.serial < origin.serial.get()
    }
}

/// Invalid original receive admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Not a physical receive stream.
    Source,
    /// Receipt serial exhausted; close admission rather than wrap.
    Exhausted,
}

/// Exactly one sequencer owned by the original epoch-bound mailbox.
#[derive(Debug)]
pub struct Sequencer {
    epoch: Epoch,
    clock: Clock,
    serial: u64,
}

impl Sequencer {
    /// Start a new epoch's serialized receipt owner.
    #[must_use = "retain the newly initialized receive owner"]
    pub const fn new(epoch: Epoch, clock: Clock) -> Self {
        Self {
            epoch,
            clock,
            serial: 0,
        }
    }

    /// Snapshot under the original mailbox lock.
    #[must_use = "retain the ordered receive boundary"]
    pub const fn boundary(&self) -> Boundary {
        Boundary {
            epoch: self.epoch,
            clock: self.clock,
            serial: self.serial,
        }
    }

    /// Admit a complete CPU-owned receive record and retain its original
    /// clock sample. No allocation, packet parsing, or station lock.
    ///
    /// # Errors
    /// Wrong physical stream or exhausted serial.
    pub fn stamp(&mut self, ring: RingKind, ticks: u64) -> Result<Origin, Error> {
        if ring.is_tx() {
            return Err(Error::Source);
        }
        let serial = self
            .serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        self.serial = serial.get();
        Ok(Origin {
            epoch: self.epoch,
            ring,
            serial,
            stamp: Stamp {
                clock: self.clock,
                ticks,
            },
        })
    }
}
